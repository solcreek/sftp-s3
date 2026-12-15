package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aws/smithy-go"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

// Property tests: each states a rule that holds for every input, checks it
// against many generated inputs, and is named after the rule. Fuzz targets
// run their seeds with `go test`; `make fuzz` explores further.

// propRand returns the generator for one property run. A failed run logs its
// seed; PROPERTY_SEED=<seed> replays it.
func propRand(t *testing.T) *rand.Rand {
	t.Helper()
	seed := propSeed(t)
	return rand.New(rand.NewPCG(seed, seed))
}

// propSeed returns the seed for one property test, logged if it fails. Each
// subtest draws from runRand(seed, run), so one subtest replays on its own.
func propSeed(t *testing.T) uint64 {
	t.Helper()
	seed := rand.Uint64()
	if s := os.Getenv("PROPERTY_SEED"); s != "" {
		var err error
		if seed, err = strconv.ParseUint(s, 10, 64); err != nil {
			t.Fatalf("PROPERTY_SEED: %v", err)
		}
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("replay with PROPERTY_SEED=%d", seed)
		}
	})
	return seed
}

func runRand(seed uint64, run int) *rand.Rand { return rand.New(rand.NewPCG(seed, uint64(run))) }

func randBytesFrom(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	return b
}

// ---------- paths ----------

func FuzzKeyStaysUnderRoot(f *testing.F) {
	for _, p := range []string{"", "/", ".", "..", "a.txt", "/a/b.txt", "../bob/x", "/a/../../b",
		"./a//b/", "a/..", "a/./b", "....", "a/...", "\x00", "/\\..\\x", "a/b/../../.."} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		for _, root := range []string{"", "p/alice/"} {
			u := &userFS{root: root}
			k := u.key(p)
			rel, ok := strings.CutPrefix(k, root)
			if !ok {
				t.Fatalf("root %q: key(%q) = %q, outside the root", root, p, k)
			}
			if isRoot(p) != (rel == "") {
				t.Fatalf("root %q: key(%q) = %q, but isRoot = %v", root, p, k, isRoot(p))
			}
			if rel != "" {
				for _, seg := range strings.Split(rel, "/") {
					if seg == "" || seg == "." || seg == ".." {
						t.Fatalf("root %q: key(%q) = %q has the segment %q", root, p, k, seg)
					}
				}
			}
			if again := u.key(rel); again != k {
				t.Fatalf("root %q: key(%q) = %q, but the key of its own path is %q", root, p, k, again)
			}
			want := k + "/"
			if rel == "" {
				want = k
			}
			if dk := u.dirKey(p); dk != want {
				t.Fatalf("root %q: dirKey(%q) = %q, want %q", root, p, dk, want)
			}
		}
	})
}

// ---------- errors ----------

func FuzzMapErrReportsOnlyMissingKeysAsNotExist(f *testing.F) {
	for _, c := range []string{"NoSuchKey", "NotFound", "AccessDenied", "", "nosuchkey", "NoSuchBucket", "NoSuchUpload"} {
		f.Add(c)
	}
	f.Fuzz(func(t *testing.T, code string) {
		missing := code == "NoSuchKey" || code == "NotFound"
		for _, err := range []error{&smithy.GenericAPIError{Code: code}, fmt.Errorf("op: %w", &smithy.GenericAPIError{Code: code})} {
			got := mapErr(err)
			if missing && got != os.ErrNotExist {
				t.Fatalf("mapErr(%v) = %v, want os.ErrNotExist", err, got)
			}
			if !missing && got != err {
				t.Fatalf("mapErr(%v) = %v, want it unchanged", err, got)
			}
		}
	})
}

// ---------- logs ----------

func FuzzLoggedNameIsBoundedValidUTF8(f *testing.F) {
	for _, s := range []string{"", "alice", strings.Repeat("a", 64), strings.Repeat("a", 65),
		strings.Repeat("é", 40), strings.Repeat("a", 63) + "日本", "\xff\xfe", strings.Repeat("\xff", 100)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := loggedName(s)
		if !utf8.ValidString(got) {
			t.Fatalf("loggedName(%q) = %q, not valid UTF-8", s, got)
		}
		valid := strings.ToValidUTF8(s, "�")
		if len(valid) <= maxLoggedName {
			if got != valid {
				t.Fatalf("loggedName(%q) = %q, want it whole", s, got)
			}
			return
		}
		suffix := fmt.Sprintf("...(%d bytes)", len(valid))
		kept, ok := strings.CutSuffix(got, suffix)
		if !ok {
			t.Fatalf("loggedName(%q) = %q, want the length noted as %q", s, got, suffix)
		}
		if !strings.HasPrefix(valid, kept) || len(kept) > maxLoggedName || len(kept) <= maxLoggedName-utf8.UTFMax {
			t.Fatalf("loggedName(%q) kept %q (%d bytes), want a prefix cut on the rune boundary before byte %d",
				s, kept, len(kept), maxLoggedName)
		}
	})
}

// ---------- uploads ----------

// An upload whose writes arrive in any order succeeds exactly when no more
// than the window's bytes ever wait for a gap to fill, and then the stored
// bytes are the file.
func TestPropertyStreamWriterReordersWithinTheWindow(t *testing.T) {
	r := propRand(t)
	for range 500 {
		data := randBytesFrom(r, r.IntN(4096))
		var offs []int64
		var parts [][]byte
		for off := 0; off < len(data); {
			end := min(off+1+r.IntN(300), len(data))
			offs, parts = append(offs, int64(off)), append(parts, data[off:end])
			off = end
		}
		order := r.Perm(len(parts))
		window := int64(r.IntN(2048))

		// What the window admits: parked bytes are those written ahead of
		// the first byte not yet written.
		admitted := true
		written := make([]bool, len(parts))
		next := 0
		var parked int64
		for _, i := range order {
			if i != next {
				if parked+int64(len(parts[i])) > window {
					admitted = false
					break
				}
				parked += int64(len(parts[i]))
				written[i] = true
				continue
			}
			written[i] = true
			for next < len(parts) && written[next] {
				if next != i {
					parked -= int64(len(parts[next]))
				}
				next++
			}
		}

		up, got := captureUpload()
		w := newStreamWriter(window, up)
		for _, i := range order {
			if _, err := w.WriteAt(parts[i], offs[i]); err != nil {
				break
			}
		}
		err := w.Close()
		if admitted != (err == nil) {
			t.Fatalf("%d bytes in %d writes, window %d, order %v: Close = %v, want admitted=%v",
				len(data), len(parts), window, order, err, admitted)
		}
		if b, _ := got(); err == nil && !bytes.Equal(b, data) {
			t.Fatalf("window %d, order %v: stored %d bytes that differ from the %d written", window, order, len(b), len(data))
		}
	}
}

// Whatever the writes, an upload that reports success stored every byte
// from 0 to the end of the furthest write, each as last written.
func TestPropertyStreamWriterNeverStoresSilentlyWrongBytes(t *testing.T) {
	r := propRand(t)
	for range 2000 {
		var file []byte
		var set []bool
		type write struct {
			off int64
			p   []byte
		}
		// A file cut into aligned chunks, as clients write it, plus a few
		// writes that rewrite or overlap them, all in any order.
		var writes []write
		for off := 0; off < 48; off += 8 {
			writes = append(writes, write{int64(off), randBytesFrom(r, 8)})
		}
		for range r.IntN(3) {
			writes = append(writes, write{int64(4 * r.IntN(12)), randBytesFrom(r, 4*(1+r.IntN(4)))})
		}
		r.Shuffle(len(writes), func(i, j int) { writes[i], writes[j] = writes[j], writes[i] })
		for _, wr := range writes {
			off, n, p := int(wr.off), len(wr.p), wr.p
			if end := off + n; end > len(file) {
				file, set = append(file, make([]byte, end-len(file))...), append(set, make([]bool, end-len(set))...)
			}
			copy(file[off:], p)
			for i := off; i < off+n; i++ {
				set[i] = true
			}
		}

		up, got := captureUpload()
		w := newStreamWriter(1<<20, up)
		for _, wr := range writes {
			if _, err := w.WriteAt(wr.p, wr.off); err != nil {
				break
			}
		}
		if err := w.Close(); err != nil {
			continue
		}
		b, _ := got()
		for i, ok := range set {
			if !ok {
				t.Fatalf("writes %v: Close succeeded with byte %d never written", writes, i)
			}
		}
		if !bytes.Equal(b, file) {
			t.Fatalf("writes %v: Close succeeded and stored %x, want %x", writes, b, file)
		}
	}
}

// ---------- bans ----------

// Ban lengths start at the first ban's, double with each repeat, and never
// pass the cap, for every setting the configuration accepts (1s to 30 days).
func TestPropertyBanLengthDoublesUpToTheCap(t *testing.T) {
	r := propRand(t)
	const longest = 30 * 24 * time.Hour
	for range 2000 {
		ban := time.Second + time.Duration(r.Int64N(int64(longest-time.Second)))
		maxBan := ban + time.Duration(r.Int64N(int64(longest-ban)+1))
		l := newLimiter(1, time.Minute, ban, maxBan, 10, time.Now)
		prev := l.banLength(1)
		if prev != ban {
			t.Fatalf("ban %v, cap %v: first ban lasts %v", ban, maxBan, prev)
		}
		for n := 2; n <= 64; n++ {
			d := l.banLength(n)
			if want := min(2*prev, maxBan); d != want {
				t.Fatalf("ban %v, cap %v: ban %d lasts %v, want %v (twice %v, at most the cap)", ban, maxBan, n, d, want, prev)
			}
			prev = d
		}
	}
}

// banModel is the documented ban rule for one client: SFTP_BAN_THRESHOLD
// failures within SFTP_BAN_WINDOW ban it; failures during a ban are
// ignored; each further ban within SFTP_BAN_MAX_DURATION of the end of the
// last one lasts twice as long, up to SFTP_BAN_MAX_DURATION.
type banModel struct {
	failures []time.Time
	until    time.Time // end of the current or last ban
	streak   int       // the last ban's place in its run of repeats
}

func (m *banModel) fail(now time.Time, l *limiter) bool {
	if now.Before(m.until) {
		return false
	}
	kept := m.failures[:0]
	for _, f := range m.failures {
		if f.After(now.Add(-l.window)) {
			kept = append(kept, f)
		}
	}
	m.failures = append(kept, now)
	if len(m.failures) < l.threshold {
		return false
	}
	if m.streak > 0 && now.Before(m.until.Add(l.maxBan)) {
		m.streak++
	} else {
		m.streak = 1
	}
	m.failures, m.until = nil, now.Add(l.banLength(m.streak))
	return true
}

func TestPropertyLimiterFollowsTheBanRules(t *testing.T) {
	r := propRand(t)
	clients := []net.Addr{tcp("192.0.2.1:1000"), tcp("192.0.2.2:1000"), tcp("[2001:db8::1]:1000"), tcp("[2001:db8::2]:1000")}
	for run := range 300 {
		clk := newFakeClock()
		window := time.Duration(1+r.IntN(10)) * time.Minute
		ban := time.Duration(1+r.IntN(10)) * time.Minute
		maxBan := ban * time.Duration(1+r.IntN(8))
		l := newLimiter(1+r.IntN(4), window, ban, maxBan, 1000, clk.now)
		models := map[netip.Prefix]*banModel{}
		var totalBans int64
		var steps []string
		for range 60 {
			switch r.IntN(4) {
			case 0:
				d := time.Duration(r.Int64N(int64(window)))
				clk.advance(d)
				steps = append(steps, "+"+d.String())
			case 1:
				d := maxBan + time.Duration(r.Int64N(int64(maxBan)))
				clk.advance(d)
				steps = append(steps, "+"+d.String())
			default:
				a := clients[r.IntN(len(clients))]
				k, _ := clientKey(a)
				if models[k] == nil {
					models[k] = &banModel{}
				}
				if models[k].fail(clk.now(), l) {
					totalBans++
				}
				l.fail(a)
				steps = append(steps, "fail "+clientName(k))
			}
			for _, a := range clients {
				k, _ := clientKey(a)
				m := models[k]
				want := m != nil && clk.now().Before(m.until)
				if got := l.banned(a); got != want {
					t.Fatalf("run %d (threshold %d, window %v, ban %v, cap %v), after %v: %s banned = %v, want %v",
						run, l.threshold, window, ban, maxBan, steps, clientName(k), got, want)
				}
				if r.IntN(4) == 0 {
					if allowed := l.allow(a); allowed != !want {
						t.Fatalf("run %d, after %v: %s allow = %v, want %v", run, steps, clientName(k), allowed, !want)
					}
				}
				if want && !l.hosts[k].until.Equal(m.until) {
					t.Fatalf("run %d (threshold %d, window %v, ban %v, cap %v), after %v: %s banned until %v, want %v",
						run, l.threshold, window, ban, maxBan, steps, clientName(k), l.hosts[k].until, m.until)
				}
			}
			activeBans := 0
			for _, m := range models {
				if clk.now().Before(m.until) {
					activeBans++
				}
			}
			if gotTotal, gotNow := l.counts(); gotTotal != totalBans || gotNow != activeBans {
				t.Fatalf("run %d, after %v: counts() = (%d, %d), want (%d, %d)",
					run, steps, gotTotal, gotNow, totalBans, activeBans)
			}
		}
	}
}

func TestPropertyBanTableStaysBounded(t *testing.T) {
	r := propRand(t)
	for range 200 {
		clk := newFakeClock()
		maxHosts := 1 + r.IntN(8)
		l := newLimiter(1+r.IntN(3), time.Minute, time.Minute, time.Hour, maxHosts, clk.now)
		for range 200 {
			clk.advance(time.Duration(r.Int64N(int64(2 * time.Minute))))
			l.fail(tcp(fmt.Sprintf("10.0.%d.%d:22", r.IntN(4), r.IntN(256))))
			if len(l.hosts) > maxHosts {
				t.Fatalf("%d clients tracked, cap %d", len(l.hosts), maxHosts)
			}
		}
	}
}

// ---------- passwords ----------

// A password login succeeds exactly when a known user gives their own
// password as the one answer, and every refusal waits the failure delay,
// whatever the client answers (keyboard-interactive replies included).
func TestPropertyPasswordChecksAcceptOnlyThePasswordAndDelayEveryRefusal(t *testing.T) {
	r := propRand(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("carol-pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users := map[string]User{"alice": {Password: "alice-pw"}, "carol": {PasswordHash: string(hash)}}
	const delay = 5 * time.Millisecond
	var slept time.Duration
	a := authenticator{
		users:  func() map[string]User { return users },
		delay:  delay,
		sleep:  func(d time.Duration) { slept += d },
		locate: func(string, User) (string, string) { return "b", "" },
	}
	guesses := []string{"alice-pw", "carol-pw", "", "wrong", string(hash), "alice-pw ", "ALICE-PW"}
	for range 150 {
		user := []string{"alice", "carol", "carol", "alice", "mallory"}[r.IntN(5)]
		var answers []string
		for range []int{0, 1, 1, 1, 2, 3}[r.IntN(6)] {
			answers = append(answers, guesses[r.IntN(len(guesses))])
		}
		askErr := r.IntN(8) == 0
		interactive := askErr || len(answers) != 1 || r.IntN(2) == 0

		slept = 0
		var perms *ssh.Permissions
		if interactive {
			perms, err = a.keyboardInteractive(connMeta{user: user}, func(_, _ string, _ []string, _ []bool) ([]string, error) {
				if askErr {
					return nil, io.ErrUnexpectedEOF
				}
				return answers, nil
			})
		} else {
			perms, err = a.password(connMeta{user: user}, []byte(answers[0]))
		}

		_, known := users[user]
		want := !askErr && len(answers) == 1 && known && answers[0] == user+"-pw"
		if (err == nil) != want || (err == nil) != (perms != nil) {
			t.Fatalf("%s answering %q (interactive %v, ask error %v): err %v, want accepted=%v", user, answers, interactive, askErr, err, want)
		}
		wantSleep := delay
		if want {
			wantSleep = 0
		}
		if slept != wantSleep {
			t.Fatalf("%s answering %q (interactive %v, ask error %v): slept %v, want %v", user, answers, interactive, askErr, slept, wantSleep)
		}
		if err != nil && !errors.Is(err, errWrongPassword) && !errors.Is(err, errUnknownUser) && !askErr {
			t.Fatalf("%s answering %q: refusal %v names no reason", user, answers, err)
		}
	}
}
