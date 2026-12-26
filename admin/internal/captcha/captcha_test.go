package captcha

import (
	"math"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// passMark is what a visitor passes at on an install that has not chosen
// another threshold.
const passMark = settings.DefaultBuiltinScoreThreshold

// Fully human-like signal: input events present, slow click, jittery trail.
func TestScore_HumanLike(t *testing.T) {
	s := &Signal{
		HasMouseEvents: true,
		ClickAt:        3000,
		MouseTrail: [][]float64{
			{10, 10, 0}, {25, 18, 30}, {42, 31, 60}, {55, 50, 90},
			{72, 68, 120}, {90, 85, 150}, {100, 99, 180},
		},
		WindowSize: []float64{1280, 800},
	}
	if got := Score(s, ""); got < 0.9 {
		t.Errorf("human-like score should stay near 1.0, got %f", got)
	}
}

// No input events + instant click + window 0 = clearly a bot.
func TestScore_BotLike(t *testing.T) {
	s := &Signal{
		HasMouseEvents: false,
		HasTouchEvents: false,
		ClickAt:        50,
		WindowSize:     []float64{0, 0},
	}
	if got := Score(s, ""); got >= 0.5 {
		t.Errorf("bot-like score should be below threshold, got %f", got)
	}
}

// Headless automation tell: reports mouse events but the trail is just the
// click point (Playwright/Puppeteer .click() with no human mousemove run),
// while clickAt and windowSize look innocuous.  This is the real signal a
// headless Chromium POSTed (scoring 0.7 before the <=1-pt penalty); it must now
// fall below threshold so the math fallback engages instead of clearing on
// behavioral alone.
func TestScore_HeadlessEmptyTrail(t *testing.T) {
	s := &Signal{
		HasMouseEvents: true,
		ClickAt:        1073,
		MouseTrail:     [][]float64{{584, 394, 1612}},
		WindowSize:     []float64{1280, 720},
		ScreenSize:     []float64{1280, 720},
	}
	if got := Score(s, ""); got >= 0.5 {
		t.Errorf("headless empty-trail score should be below 0.5, got %f", got)
	}
}

// A trail of 2-4 points is a hurried hand's or a program's that moves the
// cursor in a few steps, and nothing in it says which: it takes 0.3, far from
// the penalty of the <=1-pt trail, and at the default threshold that is the
// arithmetic -- which a person solves -- and no pass.
func TestScore_ShortTrailIsAskedTheArithmetic(t *testing.T) {
	s := &Signal{
		HasMouseEvents: true,
		ClickAt:        1500,
		MouseTrail:     [][]float64{{200, 150, 40}, {260, 210, 80}, {305, 248, 120}},
		WindowSize:     []float64{1280, 800},
		ScreenSize:     []float64{1920, 1080},
	}
	if got := Score(s, ""); got < 0.69 || got > 0.71 || got >= passMark {
		t.Errorf("a trail of three points: %f, want 0.7, below the default threshold %v", got, passMark)
	}
}

// Perfectly straight trail = suspected bot (-0.3).  The timing here is human:
// the point is to isolate the geometry penalty from the motion checks below,
// which a fixed-interval fixture would also trip.
func TestScore_StraightLine(t *testing.T) {
	jitter := []float64{0, 17, 41, 58, 84, 96, 121, 149, 160, 188, 213, 226}
	dist := []float64{0, 8, 21, 33, 52, 74, 99, 126, 148, 163, 172, 178}
	trail := make([][]float64, 0, len(jitter))
	for i := range jitter {
		trail = append(trail, []float64{dist[i], dist[i], jitter[i]})
	}
	s := &Signal{
		HasMouseEvents: true,
		ClickAt:        3000,
		MouseTrail:     trail,
		WindowSize:     []float64{1200, 800},
	}
	if got := Score(s, ""); got > 0.71 || got < 0.69 || got >= passMark {
		t.Errorf("a straight line: %f, want 0.7, below the default threshold %v", got, passMark)
	}
}

// A path can be curved enough to satisfy the geometry check and still be
// drawn by a driver: fixed interval per step, constant speed.  Nothing read
// the trail's time axis before, so that shape scored a clean 1.0 -- which is
// what a production headless crawler was actually doing.
func TestScore_SyntheticMotionIsCaught(t *testing.T) {
	trail := make([][]float64, 0, 20)
	for i := 0; i < 20; i++ {
		// A curve (so the straightness test is satisfied), stepped every 16ms
		// at a constant rate.
		x := float64(i * 12)
		y := 200 + 90*math.Sin(float64(i)/6)
		trail = append(trail, []float64{x, y, float64(i * 16)})
	}
	s := &Signal{
		HasMouseEvents: true,
		ClickAt:        4200,
		MouseTrail:     trail,
		WindowSize:     []float64{1200, 800},
	}
	// One tell alone leads to the arithmetic and no further: real hardware can
	// produce a regular interval.
	if got := Score(s, ""); got >= passMark || got < 0.5 {
		t.Errorf("driver-stepped motion: %f, want one deduction, below the default threshold %v", got, passMark)
	}

	// Fixed interval AND constant speed: no hand does both, and an install
	// with the old threshold of 0.5 refuses it as well.
	flat := make([][]float64, 0, 20)
	for i := 0; i < 20; i++ {
		flat = append(flat, []float64{float64(i * 12), float64(i * 9), float64(i * 16)})
	}
	s2 := &Signal{HasMouseEvents: true, ClickAt: 4200, MouseTrail: flat, WindowSize: []float64{1200, 800}}
	if got := Score(s2, ""); got >= 0.5 {
		t.Errorf("fixed-interval constant-speed motion should fail, got %f", got)
	}
}

// The same shape with a hand behind it -- gaps that scatter, speed that rises
// and falls -- must stay well clear of the threshold.
func TestScore_HumanMotionSurvivesTheMotionChecks(t *testing.T) {
	gaps := []float64{0, 9, 23, 31, 48, 55, 71, 88, 96, 119, 131, 152, 168, 174, 199, 221}
	// Accelerate, then slow into the target.
	step := []float64{0, 4, 13, 27, 46, 70, 99, 132, 160, 182, 197, 206, 212, 215, 217, 218}
	trail := make([][]float64, 0, len(gaps))
	for i := range gaps {
		trail = append(trail, []float64{step[i], 300 + 60*math.Sin(float64(i)/5), gaps[i]})
	}
	s := &Signal{
		HasMouseEvents: true,
		ClickAt:        2600,
		MouseTrail:     trail,
		WindowSize:     []float64{1440, 900},
	}
	if got := Score(s, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/151.0.0.0"); got < 0.9 {
		t.Errorf("human-shaped motion must not be penalised, got %f", got)
	}
}

// The step lengths a real CDP-driven Chrome produced, captured from a live
// run against the challenge page: 69 segments carrying 8 distinct lengths,
// because each leg of the movement was divided into equal steps.  Its timing
// jittered normally and its overall spread was wide, so this is the property
// that gave it away -- pinned here so a future rewrite of the scoring cannot
// quietly stop catching it.
func TestScore_RealDriverStepQuantisation(t *testing.T) {
	legs := [][2]float64{{6.40, 20}, {5.66, 8}, {6.32, 6}, {6.71, 10}, {7.62, 9}, {16.40, 15}, {15.81, 6}, {15.00, 5}}
	trail := [][]float64{{0, 0, 0}}
	x, ts := 0.0, 0.0
	jit := []float64{11, 16, 31, 5, 26, 15, 17, 16, 7, 25, 14, 15}
	i := 0
	for _, leg := range legs {
		for n := 0; n < int(leg[1]); n++ {
			x += leg[0]
			ts += jit[i%len(jit)]
			i++
			trail = append(trail, []float64{x, 200, ts})
		}
	}
	s := &Signal{HasMouseEvents: true, ClickAt: 4000, MouseTrail: trail, WindowSize: []float64{1200, 800}}
	if got := Score(s, ""); got >= 0.5 {
		t.Errorf("a driver's step quantisation should fail the check, got %f", got)
	}
}

// The same length of trail from a hand: every segment a different length,
// because the hand is accelerating between samples that land on a clock.
func TestScore_LongHumanTrailIsNotQuantised(t *testing.T) {
	trail := [][]float64{}
	x, y, ts := 40.0, 300.0, 0.0
	// Accelerate away, drift, then settle -- no two steps alike.
	for i := 0; i < 70; i++ {
		v := 3 + 26*math.Sin(float64(i)/22) + 2.5*math.Sin(float64(i)/2.3)
		x += v
		y += 0.9*math.Cos(float64(i)/7) + 0.35*math.Sin(float64(i)/1.7)
		ts += 7 + 11*math.Abs(math.Sin(float64(i)/3.1))
		trail = append(trail, []float64{math.Round(x), math.Round(y), math.Round(ts)})
	}
	s := &Signal{HasMouseEvents: true, ClickAt: 3400, MouseTrail: trail, WindowSize: []float64{1440, 900}}
	if got := Score(s, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15"); got < 0.9 {
		t.Errorf("a long human trail must stay clean, got %f", got)
	}
}

// handAt is a hand that takes secs to bring the cursor some 440 px to the box,
// as the page notes it on a screen that refreshes hz times a second: setting
// off, slowing down, along a bent path, one mousemove a frame, in whole pixels
// and whole milliseconds, and none in a frame the pointer stayed where it was.
func handAt(hz, secs float64, rnd *rand.Rand) *Signal {
	s := &Signal{HasMouseEvents: true, ClickAt: 2400, WindowSize: []float64{1440, 900}, ScreenSize: []float64{2560, 1440}}
	frame, phase, bend := 1000/hz, rnd.Float64(), 25+50*rnd.Float64()
	last := [2]float64{-1, -1}
	for n, i := secs*hz, 0.0; i <= n; i++ {
		u := i / n
		way := u * u * u * (10 - 15*u + 6*u*u) // the textbook's reach
		at := [2]float64{
			math.Round(200 + 400*way + 0.3*rnd.NormFloat64()),
			math.Round(500 - 180*way + bend*math.Sin(math.Pi*way) + 0.3*rnd.NormFloat64()),
		}
		if at == last {
			continue
		}
		last = at
		if len(s.MouseTrail) < 200 { // as challenge.js
			s.MouseTrail = append(s.MouseTrail, []float64{at[0], at[1], math.Round(4000 + (phase+i)*frame + 0.1*rnd.NormFloat64())})
		}
	}
	return s
}

// On a fast screen a hand's steps are few pixels long and come at equal gaps,
// and a slow hand's are as short on any: neither is a program's doing.
func TestScore_AHandOnAnyScreen(t *testing.T) {
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36"
	rnd := rand.New(rand.NewSource(1))
	for _, hz := range []float64{60, 75, 90, 100, 120, 144, 165, 240} {
		for _, secs := range []float64{0.6, 0.9, 1.5, 2.5} {
			if hz*secs > 500 {
				continue // of so many moves the page notes the first 200, and a reach sets off straight
			}
			for i := 0; i < 100; i++ {
				if s := handAt(hz, secs, rnd); Score(s, ua) < passMark {
					t.Errorf("%v Hz, %v s: score %.2f, %+v", hz, secs, Score(s, ua), motionRegularity(s.MouseTrail))
					break
				}
			}
		}
	}
}

// A program that goes from spot to spot in steps as short as those is told by
// having none that is shorter: it neither sets off nor comes to rest.
func TestScore_AProgramInSmallSteps(t *testing.T) {
	gaps := []float64{11, 16, 31, 5, 26, 15, 17, 16, 7, 25, 14, 15}
	var trail [][]float64
	x, y, ts := 100.0, 100.0, 1500.0
	for _, leg := range [][3]float64{{5, 1, 22}, {3, 4, 18}, {-2, 5, 25}, {4, 4, 20}} {
		for i := 0; i < int(leg[2]); i++ {
			x, y, ts = x+leg[0], y+leg[1], ts+gaps[len(trail)%len(gaps)]
			trail = append(trail, []float64{x, y, ts})
		}
	}
	s := &Signal{HasMouseEvents: true, ClickAt: 3400, MouseTrail: trail, WindowSize: []float64{1440, 900}}
	if got := Score(s, ""); got >= 0.5 {
		t.Errorf("steps of 5 and 6 px and no other: score %.2f, %+v", got, motionRegularity(trail))
	}
}

// isTrusted is set by the browser and cannot be forged upward, so an input
// event the page dispatched to itself is decisive.
func TestScore_UntrustedEvents(t *testing.T) {
	s := &Signal{HasMouseEvents: true, ClickAt: 2000, Untrusted: true,
		MouseTrail: [][]float64{{10, 10, 0}, {40, 33, 21}, {90, 60, 44}, {130, 92, 77}, {180, 120, 105}, {210, 141, 138}},
		WindowSize: []float64{1200, 800}}
	if got := Score(s, ""); got >= 0.5 {
		t.Errorf("self-dispatched input should fail, got %f", got)
	}
}

// A phone that cannot touch, moving a mouse cursor, is a desktop wearing a
// phone's name.  The reverse (touch from a desktop UA) is ordinary hardware
// and must not be penalised.
func TestScore_MobileUAContradiction(t *testing.T) {
	trail := [][]float64{{5, 5, 0}, {31, 24, 18}, {66, 51, 39}, {102, 88, 63}, {141, 120, 92}, {166, 140, 121}}
	mobile := "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/151.0.0.0 Mobile Safari/537.36"

	fake := &Signal{HasMouseEvents: true, ClickAt: 3000, MouseTrail: trail,
		WindowSize: []float64{412, 915}, MaxTouchPoints: 0}
	if got := Score(fake, mobile); got >= 0.5 {
		t.Errorf("phone UA with no touch capability and a cursor trail should fail, got %f", got)
	}

	real := &Signal{HasTouchEvents: true, ClickAt: 3000, WindowSize: []float64{412, 915}, MaxTouchPoints: 5}
	if got := Score(real, mobile); got < 0.9 {
		t.Errorf("an actual phone must be unaffected, got %f", got)
	}

	touchLaptop := &Signal{HasTouchEvents: true, HasMouseEvents: true, ClickAt: 3000, MouseTrail: trail,
		WindowSize: []float64{1440, 900}, MaxTouchPoints: 10}
	if got := Score(touchLaptop, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/151.0.0.0"); got < 0.9 {
		t.Errorf("a touch-capable desktop must be unaffected, got %f", got)
	}
}

// A visitor on a phone or a tablet ticks the box with a finger, and the browser
// follows the tap with the mouse events of a page that knows no touch: one
// mousemove, down, up, click.  The signals here are what Chromium and WebKit
// post for a tap; the touch points are what the browsers report on a device
// (Chrome and Firefox on Android five, or two on an old one; Safari five) and
// what the browser drivers' phone emulation reports.
func TestScore_Tap(t *testing.T) {
	const (
		android = "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
		iphone  = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
		ipad    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
		laptop  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
	)
	// tap: the moves the browser added (one a tap that met something to click)
	// and the touch points the device reports.
	tap := func(moves, points int) *Signal {
		s := &Signal{HasMouseEvents: moves > 0, HasTouchEvents: true, ClickAt: 2700, MaxTouchPoints: points,
			WindowSize: []float64{412, 839}, ScreenSize: []float64{412, 915}}
		for i := 0; i < moves; i++ {
			s.MouseTrail = append(s.MouseTrail, []float64{150 + 7*float64(i), 420 - 40*float64(i), 2782 + 640*float64(i)})
		}
		return s
	}
	click := tap(1, 10)
	click.HasTouchEvents = false

	for _, c := range []struct {
		name string
		s    *Signal
		ua   string
		want float64
	}{
		{"Android", tap(1, 5), android, 1},
		{"an old Android phone", tap(1, 2), android, 1},
		{"an iPhone", tap(1, 5), iphone, 1},
		{"an iPad, which names itself a Mac", tap(1, 5), ipad, 1},
		{"a laptop's touch screen", tap(1, 10), laptop, 1},
		{"three taps beside the box, then one on it", tap(4, 5), android, 1},
		{"a driver playing an Android phone", tap(1, 1), android, 0.4},
		{"a driver playing an iPhone in WebKit", tap(1, 0), iphone, 0},
		{"a driver's click() on a machine with a touch screen", click, laptop, 0.4},
	} {
		if got := Score(c.s, c.ua); got < c.want-0.01 || got > c.want+0.01 {
			t.Errorf("%s: score %.2f, want %.2f", c.name, got, c.want)
		}
	}
}

// testBinding is the client the token tests issue for: one address, one
// host, a Chrome-shaped fingerprint over TCP, the chain that ends in a
// CAPTCHA.
var testBinding = Binding{Key: "203.0.113.5", Host: "example.com", JA4: "t13d1516h2_8daaf6152771_d8a2da3f94cd", Chain: "pow_then_captcha"}

func issueFor(base string, b Binding) string { return IssueToken(base, time.Now(), b) }

func verifyFor(tok, base string, b Binding) (Claims, bool) {
	return VerifyToken(tok, base, 900, b.Key, b.Host, b.JA4)
}

func TestVerifyMath(t *testing.T) {
	const base = "test-base-secret"
	ct := issueFor(base, testBinding)
	a, b, token := MathChallenge(base, ct)
	correctStr := strconv.Itoa(a + b)
	if !VerifyMath(correctStr, token, ct, base, 900) {
		t.Errorf("correct answer should verify (a=%d b=%d ans=%s)", a, b, correctStr)
	}
	if VerifyMath("0", token, ct, base, 900) && a+b != 0 {
		t.Error("zero answer should not verify (unless a+b==0)")
	}
	if VerifyMath("not a number", token, ct, base, 900) {
		t.Error("non-numeric answer should fail")
	}
	if VerifyMath(correctStr, token, ct, "another-secret", 900) {
		t.Error("token signed with another secret should not verify")
	}
	// The question is bound to the page it was drawn for: the same sum under
	// another page's token does not verify.
	if VerifyMath(correctStr, token, issueFor(base, testBinding), base, 900) {
		t.Error("a question answered under another page's token should not verify")
	}
	// Freshness: validSecs=-1 forces the stale branch (now-issued >= 0 > -1).
	if VerifyMath(correctStr, token, ct, base, -1) {
		t.Error("token outside the freshness window should not verify")
	}
}

// TokenAge reads the whole seconds since the token's issue; the floor the
// verify applies is TokenMinAgeSeconds of them.
func TestTokenAge(t *testing.T) {
	const base = "test-base-secret"
	issue := time.Unix(1_700_000_000, 0)
	tok := IssueToken(base, issue, testBinding)
	if age, ok := TokenAge(tok, issue.Add(2500*time.Millisecond)); !ok || age != 2 {
		t.Errorf("age = %d, %v; want 2, true", age, ok)
	}
	if age, ok := TokenAge(tok, issue); !ok || age != 0 {
		t.Errorf("age at issue = %d, %v; want 0, true", age, ok)
	}
	if _, ok := TokenAge("x.y.z", issue); ok {
		t.Error("a token without a time must not report an age")
	}
}

func TestVerifyToken(t *testing.T) {
	const base = "test-base-secret"
	tok := issueFor(base, testBinding)
	claims, ok := verifyFor(tok, base, testBinding)
	if !ok {
		t.Fatalf("freshly issued token should verify; got %q", tok)
	}
	if claims.Chain != testBinding.Chain || claims.JA4 != testBinding.JA4 || claims.Issued == 0 {
		t.Errorf("claims = %+v, want the binding's chain and fingerprint", claims)
	}
	if _, ok := verifyFor(tok, "another-secret", testBinding); ok {
		t.Error("token signed with another secret should not verify")
	}
	if _, ok := VerifyToken(tok, base, -1, testBinding.Key, testBinding.Host, testBinding.JA4); ok {
		t.Error("token outside the freshness window should not verify")
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 5 {
		t.Fatalf("token should have five segments, got %q", tok)
	}
	for _, bad := range []string{"", "1", "1.2", "1.2.3", "1.2.3.4", "1.2.3.4.5.6", parts[0] + "." + parts[1] + "." + parts[2] + "." + parts[3] + ".", "x." + parts[1] + "." + parts[2] + "." + parts[3] + "." + parts[4]} {
		if _, ok := verifyFor(bad, base, testBinding); ok {
			t.Errorf("malformed token %q should not verify", bad)
		}
	}
	sig := []byte(parts[4])
	sig[0] ^= 1
	if _, ok := verifyFor(strings.Join(parts[:4], ".")+"."+string(sig), base, testBinding); ok {
		t.Error("tampered signature should not verify")
	}
	// The chain travels in the clear and under the signature: rewriting it
	// is a tamper.
	if _, ok := verifyFor(parts[0]+"."+parts[1]+".captcha_only."+parts[3]+"."+parts[4], base, testBinding); ok {
		t.Error("a token with its chain rewritten should not verify")
	}
	// Two tokens issued in the same second differ: the nonce is what lets the
	// used set tell them apart.
	first, second := issueFor(base, testBinding), issueFor(base, testBinding)
	if first == second {
		t.Error("consecutive tokens must differ")
	}
}

// A token is spent by the client it was issued to: the same bind key and
// host as the pass cookie, and a connection of the same TLS stack.
func TestTokenIsBoundToTheClient(t *testing.T) {
	const base = "test-base-secret"
	tok := issueFor(base, testBinding)
	other := testBinding
	other.Key = "198.51.100.7"
	if _, ok := verifyFor(tok, base, other); ok {
		t.Error("a token fetched by one address must not verify for another")
	}
	other = testBinding
	other.Host = "other.example"
	if _, ok := verifyFor(tok, base, other); ok {
		t.Error("a token fetched on one host must not verify on another")
	}
	// A relay's range as the key: the token holds across the range's exits
	// because the key, not the address, is what it is bound to.
	relay := testBinding
	relay.Key = "192.0.2.192/26"
	rtok := issueFor(base, relay)
	if _, ok := verifyFor(rtok, base, relay); !ok {
		t.Error("a token bound to a relay's range must verify under that key")
	}
	if _, ok := verifyFor(rtok, base, testBinding); ok {
		t.Error("a token bound to a relay's range must not verify under a bare address")
	}
	// The fingerprint: another TCP stack is refused; the same stack resumed
	// (one more extension, same ciphers), the device's QUIC side, and a
	// deployment that sees no fingerprint on either request all hold.
	for _, c := range []struct {
		ja4  string
		want bool
		why  string
	}{
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", true, "the same connection"},
		{"t13d1517h2_8daaf6152771_b0da82dd1658", true, "the same stack, a resumed session"},
		{"t13d1516h1_8daaf6152771_e5627efa2ab1", true, "the same stack, HTTP/1.1 ALPN"},
		{"q13d0310h3_55b375c5d22e_cd85d2d88918", true, "the device's QUIC side"},
		{"", true, "no fingerprint on the answer"},
		{"t13d3112h2_e8f1e7e78f70_6f4d6a8e8a2c", false, "another TCP stack (a script's)"},
		{"t12d0912h1_2d2b6c6f5e1c_3f5e2a7b8c9d", false, "another TCP stack on TLS 1.2"},
	} {
		b := testBinding
		b.JA4 = c.ja4
		if _, ok := verifyFor(tok, base, b); ok != c.want {
			t.Errorf("%s (%q): verify = %v, want %v", c.why, c.ja4, ok, c.want)
		}
	}
	// A page served with no fingerprint is answerable from any.
	none := testBinding
	none.JA4 = ""
	ntok := issueFor(base, none)
	if _, ok := verifyFor(ntok, base, testBinding); !ok {
		t.Error("a token issued without a fingerprint must verify under one")
	}
}

func TestSameTLSStack(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "t13d1516h2_8daaf6152771_d8a2da3f94cd", true},
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "t13d1517h2_8daaf6152771_b0da82dd1658", true},
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "q13d0310h3_55b375c5d22e_cd85d2d88918", true},
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "t13d3112h2_e8f1e7e78f70_6f4d6a8e8a2c", false},
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "garbage", false},
		{"garbage", "garbage", true},
	} {
		if got := SameTLSStack(c.a, c.b); got != c.want {
			t.Errorf("SameTLSStack(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// A token issued in the last seconds of a UTC day still verifies in the first
// seconds of the next: the key is the issue day's, which the token names.  It
// used to be the day of verification, so the ten minutes around midnight UTC
// refused every page served before it -- and refused the arithmetic fallback
// those visitors were handed for the same reason.
func TestTokenVerifiesAcrossMidnightUTC(t *testing.T) {
	const base = "test-base-secret"
	const anchor = int64(1_700_000_000)
	issue := time.Unix(anchor-anchor%86400+86400-10, 0) // 23:59:50 UTC
	answer := issue.Add(20 * time.Second)               // 00:00:10 UTC, the next day
	if dayOf(issue.Unix()) == dayOf(answer.Unix()) {
		t.Fatal("the fixture must straddle a UTC day boundary")
	}
	b := testBinding
	tok := IssueToken(base, issue, b)
	if _, ok := verifyTokenAt(tok, base, 900, b.Key, b.Host, b.JA4, answer); !ok {
		t.Error("a ct issued before midnight UTC should verify after it")
	}
	if _, ok := verifyTokenAt(tok, base, 900, b.Key, b.Host, b.JA4, issue.Add(901*time.Second)); ok {
		t.Error("the freshness window still bounds the ct")
	}
	if _, ok := verifyTokenAt(tok, "another-secret", 900, b.Key, b.Host, b.JA4, answer); ok {
		t.Error("another secret still does not verify")
	}
	a, bb, mtok := mathChallengeAt(base, tok, issue)
	if !verifyMathAt(strconv.Itoa(a+bb), mtok, tok, base, 900, answer) {
		t.Error("a math token issued before midnight UTC should verify after it")
	}
	if verifyMathAt(strconv.Itoa(a+bb+1), mtok, tok, base, 900, answer) {
		t.Error("a wrong sum must not verify")
	}
	if verifyMathAt(strconv.Itoa(a+bb), mtok, tok, base, 900, issue.Add(901*time.Second)) {
		t.Error("the freshness window still bounds the math token")
	}
}

func TestUsedSet(t *testing.T) {
	var u UsedSet
	now := time.Unix(1_700_000_000, 0)
	if !u.consumeAt("a", TokenTTL, now) {
		t.Fatal("first use of a token must be accepted")
	}
	if u.consumeAt("a", TokenTTL, now.Add(10*time.Minute)) {
		t.Fatal("second use within the window must be refused")
	}
	if !u.consumeAt("b", TokenTTL, now) {
		t.Fatal("a different token is independent")
	}
	// Once the window has passed the token could not verify anyway, and the
	// set lets go of it.
	if !u.consumeAt("a", TokenTTL, now.Add(TokenTTL+time.Second)) {
		t.Fatal("an expired entry must not block the token")
	}
	// The sweep keeps the set bounded: fill it past the ceiling with unexpired
	// tokens and the oldest go rather than memory.
	var big UsedSet
	for i := 0; i < maxUsedTokens+2000; i++ {
		big.consumeAt(strconv.Itoa(i), TokenTTL, now)
	}
	if len(big.m) > maxUsedTokens {
		t.Errorf("set grew past its ceiling: %d", len(big.m))
	}
	// Expired entries are swept as the set is used.
	var exp UsedSet
	for i := 0; i < 1500; i++ {
		exp.consumeAt("old"+strconv.Itoa(i), time.Second, now)
	}
	for i := 0; i < 1100; i++ {
		exp.consumeAt("new"+strconv.Itoa(i), TokenTTL, now.Add(time.Minute))
	}
	if len(exp.m) > 1100 {
		t.Errorf("expired entries must be swept, set holds %d", len(exp.m))
	}
}

// A visitor who reaches the box with the keyboard alone (tab, then space)
// produces no mouse or touch event.  That is input all the same; it must not
// be scored as a page nobody touched.
func TestScore_KeyboardOnly(t *testing.T) {
	s := &Signal{Keys: 3, ClickAt: 2500, WindowSize: []float64{1280, 800}}
	if got := Score(s, "Mozilla/5.0 (X11; Linux x86_64) Chrome/155.0.0.0"); got < 0.9 {
		t.Errorf("keyboard-only interaction must score as human, got %f", got)
	}
	none := &Signal{ClickAt: 2500, WindowSize: []float64{1280, 800}}
	if got := Score(none, ""); got > 0.5 {
		t.Errorf("no input at all must still be penalised, got %f", got)
	}
}
