package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ninsei-Labs/denylist"
)

// sdnDoc is a made-up SDN.XML in the shape of OFAC's file (the 2026-10-08 publication's elements and
// namespace), with the entries given.
func sdnDoc(count string, entries ...string) string {
	return `<?xml version="1.0" standalone="yes"?>
<sdnList xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="` + sdnNamespace + `">
  <publshInformation><Publish_Date>10/08/2026</Publish_Date><Record_Count>` + count + `</Record_Count></publshInformation>
` + strings.Join(entries, "\n") + "\n</sdnList>\n"
}

func entry(last, first string, ids ...[2]string) string {
	var b strings.Builder
	b.WriteString("<sdnEntry><uid>1</uid><lastName>" + last + "</lastName>")
	if first != "" {
		b.WriteString("<firstName>" + first + "</firstName>")
	}
	b.WriteString("<sdnType>Entity</sdnType><idList>")
	for _, id := range ids {
		b.WriteString("<id><uid>2</uid><idType>" + id[0] + "</idType><idNumber>" + id[1] + "</idNumber></id>")
	}
	return b.String() + "</idList></sdnEntry>"
}

// Every address in EVM form under any coin's tag is taken, lower-cased, once, with each entry that lists it;
// other chains' addresses, other ids and near misses are not.
func TestTheSDNListGivesEveryAddressInEVMFormUnderAnyTag(t *testing.T) {
	const (
		eth  = "0xAaAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		usdt = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		bsc  = "0xcccccccccccccccccccccccccccccccccccccccc"
	)
	doc := sdnDoc("4",
		entry("GROUP ONE", "", [2]string{"Digital Currency Address - ETH", eth}, [2]string{"Digital Currency Address - XBT", "bc1qexample"}),
		entry("DOE", "Jane", [2]string{"Digital Currency Address - USDT", " " + usdt + " "}, [2]string{"Digital Currency Address - ETH", strings.ToLower(eth)}),
		entry("GROUP TWO", "", [2]string{"Digital Currency Address - BSC", bsc}, [2]string{"Digital Currency Address - TRX", "TExample"},
			[2]string{"Digital Currency Address - ETH", bsc + "d"}, [2]string{"Digital Currency Address - ETH", "0x123"}),
		entry("COMPANY", "", [2]string{"Passport", "0xdddddddddddddddddddddddddddddddddddddddd"}))
	l, err := readSDN(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		strings.ToLower(eth): {"GROUP ONE", "DOE, Jane"},
		usdt:                 {"DOE, Jane"},
		bsc:                  {"GROUP TWO"},
	}
	if l.published != "2026-10-08" || len(l.names) != len(want) {
		t.Fatalf("published %q, %d addresses %v; want 2026-10-08 and %d", l.published, len(l.names), l.names, len(want))
	}
	for a, names := range want {
		if !slices.Equal(l.names[a], names) {
			t.Errorf("%s: %v, want %v", a, l.names[a], names)
		}
	}
	// Written out, the list reads back as the same addresses with the publication's date.
	read := map[string]string{}
	for a, names := range l.names {
		read[a] = strings.Join(names, "; ")
	}
	s, err := denylist.Parse(file(denylist.Source{Name: "OFAC", URL: "https://example.org/SDN_XML.ZIP"}, l.published, read))
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "OFAC" || s.Published != "2026-10-08" || !slices.Equal(s.Addresses, []string{strings.ToLower(eth), usdt, bsc}) {
		t.Fatalf("ofac.txt reads back as %+v", s)
	}
}

// A file in another form is never read as a list of fewer addresses: each way it can differ fails.
func TestAnSDNFileInAnotherFormIsRefused(t *testing.T) {
	one := entry("GROUP", "", [2]string{"Digital Currency Address - ETH", "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
	full := sdnDoc("1", one)
	for _, c := range []struct{ name, doc, says string }{
		{"another namespace", strings.Replace(full, sdnNamespace, "http://tempuri.org/sdnList.xsd", 1), "not sdnList"},
		{"cut short", full[:len(full)/2], "EOF"},
		{"entries counted otherwise", sdnDoc("2", one), "counts 2"},
		{"no count", strings.Replace(full, "<Record_Count>1</Record_Count>", "", 1), "count"},
		{"no date", strings.Replace(full, "<Publish_Date>10/08/2026</Publish_Date>", "", 1), "date"},
		{"a date in another form", strings.Replace(full, "10/08/2026", "2026-10-08", 1), "date"},
		{"no digital currency address", sdnDoc("1", entry("GROUP", "", [2]string{"Passport", "X1"})), "no digital currency"},
		{"none in EVM form", sdnDoc("1", entry("GROUP", "", [2]string{"Digital Currency Address - XBT", "bc1q"})), "no address in EVM form"},
		{"not XML", "<html>maintenance</html>", "not sdnList"},
		{"empty", "", "no document"},
	} {
		if l, err := readSDN(strings.NewReader(c.doc)); err == nil || !strings.Contains(err.Error(), c.says) || len(l.names) > 0 {
			t.Errorf("%s: %d addresses, %v; want a refusal saying %q", c.name, len(l.names), err, c.says)
		}
	}
}

func FuzzReadSDN(f *testing.F) {
	f.Add([]byte(sdnDoc("1", entry("G", "", [2]string{"Digital Currency Address - ETH", "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}))))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := readSDN(bytes.NewReader(b))
		if err != nil {
			return
		}
		if l.published == "" || len(l.names) == 0 {
			t.Fatalf("accepted %+v", l)
		}
		for a := range l.names {
			if !evmForm.MatchString(a) {
				t.Fatalf("accepted %q", a)
			}
		}
	})
}

// The UK and EU files write addresses in free text: each in EVM form is found however it is written, and a
// longer run of hex digits is not one.
func TestEveryAddressInFreeTextIsFound(t *testing.T) {
	const a, b = "0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222"
	upper := "0x" + strings.ToUpper(a[2:])
	for _, c := range []struct {
		text string
		want []string
	}{
		{"ETH: " + a, []string{a}},
		{"Digital Currency Address: ETH " + upper + ".", []string{a}},
		{a + "," + b, []string{a, b}},
		{"<OtherInformation>" + b + "</OtherInformation>" + a, []string{a, b}},
		{"(" + a + ")\n" + a, []string{a}},
		{"tx " + a + "11223344", nil},
		{"x" + a, nil},
		{"0x" + a[3:], nil},
		{"", nil},
	} {
		if got := evmIn([]byte(c.text)); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.text, got, c.want)
		}
	}
}

func FuzzEvmIn(f *testing.F) {
	f.Add([]byte("ETH: 0x1111111111111111111111111111111111111111 and 0x2"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got := evmIn(b)
		for i, a := range got {
			if !evmForm.MatchString(a) || i > 0 && a <= got[i-1] {
				t.Fatalf("%q from %q", a, b)
			}
			if !bytes.Contains(bytes.ToLower(b), []byte(a)) {
				t.Fatalf("%q is not in the text", a)
			}
		}
	})
}

// zipped is an SDN_XML.ZIP holding doc as SDN.XML.
func zipped(t *testing.T, doc string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create("SDN.XML")
	if err == nil {
		_, err = w.Write([]byte(doc))
	}
	if err == nil {
		err = z.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// A run writes each list as its source gives it now: OFAC's addresses with the entries that list them, the
// UK's and the EU's with the notes they had and the day a new one was found; it summarises every address
// added and removed with its source; with -check it writes nothing; and a source that lists fewer than 80% of
// the addresses in its file fails the run and leaves its own file as it was. Made-up sources and addresses.
func TestARunWritesTheListsAsTheirSourcesGiveThem(t *testing.T) {
	const (
		a = "0x1111111111111111111111111111111111111111"
		b = "0x2222222222222222222222222222222222222222"
		c = "0x3333333333333333333333333333333333333333"
		d = "0x4444444444444444444444444444444444444444"
		e = "0x5555555555555555555555555555555555555555"
	)
	now := time.Date(2026, 10, 12, 6, 17, 0, 0, time.UTC)
	for _, tc := range []struct {
		name               string
		ofac, uk, eu       string // what each source gives
		check              bool
		failed             string
		ofacFile, ukFile   []string // the addresses each file then holds
		summary, unchanged []string // what the summary says, and the lists it leaves out
	}{
		{name: "the same", ofac: sdnDoc("2", entry("GROUP", "", [2]string{"Digital Currency Address - ETH", a}), entry("DOE", "Jane",
			[2]string{"Digital Currency Address - USDT", b})),
			uk: "<Designations>" + c + "</Designations>", eu: "<export>" + d + "</export>",
			ofacFile: []string{a, b}, ukFile: []string{c}, summary: []string{"the same as their sources"}},
		{name: "one in and one out", ofac: sdnDoc("2", entry("GROUP", "", [2]string{"Digital Currency Address - ETH", a}), entry("NEW", "",
			[2]string{"Digital Currency Address - ETH", e})),
			uk: "<Designations>" + c + " and " + e + "</Designations>", eu: "<export>" + d + "</export>",
			ofacFile: []string{a, e}, ukFile: []string{c, e},
			summary: []string{"## OFAC", "- added `" + e + "`: NEW", "- removed `" + b + "`", "## UK",
				"- added `" + e + "`: found in the source on 2026-10-12"}, unchanged: []string{"## EU"}},
		{name: "checked only", ofac: sdnDoc("2", entry("GROUP", "", [2]string{"Digital Currency Address - ETH", a}), entry("NEW", "",
			[2]string{"Digital Currency Address - ETH", e})),
			uk: "<Designations>" + c + "</Designations>", eu: "<export>" + d + "</export>", check: true,
			ofacFile: []string{a, b}, ukFile: []string{c}, summary: []string{"## OFAC"}, unchanged: []string{"## UK"}},
		{name: "a sharp drop", ofac: sdnDoc("1", entry("GROUP", "", [2]string{"Digital Currency Address - ETH", a})),
			uk: "<Designations>" + c + "</Designations>", eu: "<export>" + d + "</export>", failed: "OFAC: the source lists 1 addresses against the file's 2",
			ofacFile: []string{a, b}, ukFile: []string{c}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/sdn.zip":
					w.Write(zipped(t, tc.ofac))
				case "/uk.xml":
					w.Write([]byte(tc.uk))
				case "/eu.xml":
					w.Write([]byte(tc.eu))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			dir := t.TempDir()
			for name, body := range map[string]string{
				"ofac.txt": "name: OFAC\nurl: " + srv.URL + "/sdn.zip\npublished: 2026-10-08\naddresses: 2\n" + a + " # GROUP\n" + b + " # DOE, Jane\n",
				"uk.txt":   "name: UK\nurl: " + srv.URL + "/uk.xml\npublished: 2026-10-08\naddresses: 1\n" + c + " # X0001 A DESIGNATION (Regime)\n",
				"eu.txt":   "name: EU\nurl: " + srv.URL + "/eu.xml\npublished: 2026-09-22\naddresses: 1\n" + d + " # EU.1.2 An entry\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			changes, err := run(context.Background(), dir, tc.check, now, &out)
			if tc.failed != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failed) {
					t.Fatalf("%v; want a failure saying %q", err, tc.failed)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			ss, err := denylist.Read(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(ss[0].Addresses, tc.ofacFile) || !slices.Equal(ss[1].Addresses, tc.ukFile) {
				t.Fatalf("the files hold OFAC %v and UK %v; want %v and %v", ss[0].Addresses, ss[1].Addresses, tc.ofacFile, tc.ukFile)
			}
			uk, _ := os.ReadFile(filepath.Join(dir, "uk.txt"))
			if !strings.Contains(string(uk), c+" # X0001 A DESIGNATION (Regime)") {
				t.Fatalf("the UK's note was lost:\n%s", uk)
			}
			if tc.failed != "" {
				return
			}
			md := markdown(changes)
			for _, want := range tc.summary {
				if !strings.Contains(md, want) {
					t.Errorf("the summary lacks %q:\n%s", want, md)
				}
			}
			for _, not := range tc.unchanged {
				if strings.Contains(md, not) {
					t.Errorf("the summary names %q, which did not change:\n%s", not, md)
				}
			}
		})
	}
}

// The status a check writes names the digest of the files in the directory, and while main's differ, the last
// day main's were vouched for, from the status the file held; a malformed status carries nothing, and a main
// digest that is no digest writes nothing. After a check in which a source failed the files have the day main's
// had, never the day of that check, and a status that has none for main's files stays byte for byte. Made-up files.
func TestTheStatusNamesTheFilesAndWhenMainsWereLastTheSources(t *testing.T) {
	dir := t.TempDir()
	var files [][]byte
	for i, name := range denylist.Files {
		b := []byte(fmt.Sprintf("name: X%d\nurl: https://example.org/%d\npublished: 2026-10-01\naddresses: 1\n0x%040x\n", i, i, i+1))
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, b)
	}
	digest, other, corrected := denylist.Digest(files...), strings.Repeat("e", 64), strings.Repeat("c", 64)
	path := filepath.Join(dir, "checked")
	read := func() string {
		b, _ := os.ReadFile(path)
		return string(b)
	}
	day := func(d int) time.Time { return time.Date(2026, 10, d, 6, 17, 0, 0, time.UTC) }
	for _, c := range []struct {
		held, main string
		partial    bool
		on         time.Time
		want       string
	}{
		{"", digest, false, day(5), "checked 2026-10-05 " + digest + "\n"},
		{"checked 2026-10-05 " + other + "\n", other, false, day(12), "checked 2026-10-12 " + digest + " main 2026-10-05 " + other + "\n"},
		{"checked 2026-10-12 " + digest + " main 2026-10-05 " + other + "\n", other, false, day(19), "checked 2026-10-19 " + digest +
			" main 2026-10-05 " + other + "\n"},
		{"checked 2026-10-05 " + other + "\n", other, true, day(12), "checked 2026-10-05 " + digest + " main 2026-10-05 " + other + "\n"},
		{"checked 2026-10-12 " + digest + " main 2026-10-05 " + other + "\n", digest, true, day(19), "checked 2026-10-12 " + digest + "\n"},
		{"checked 2026-10-05 " + digest + "\n", digest, true, day(12), "checked 2026-10-05 " + digest + "\n"},
		{"checked 2026-10-05 " + other + "\n", corrected, true, day(12), "checked 2026-10-05 " + other + "\n"},
		{"not a status\n", other, true, day(12), "not a status\n"},
		{"", digest, true, day(12), ""},
		{"not a status\n", other, false, day(19), "checked 2026-10-19 " + digest + "\n"},
	} {
		if err := os.WriteFile(path, []byte(c.held), 0o644); err != nil {
			t.Fatal(err)
		}
		if c.held == "" {
			os.Remove(path)
		}
		if err := writeStatus(path, dir, c.main, c.partial, c.on); err != nil || read() != c.want {
			t.Errorf("held %q, main %.8s, partial %v: wrote %q (%v), want %q", c.held, c.main, c.partial, read(), err, c.want)
		}
	}
	if err := writeStatus(path, dir, "main", false, day(26)); err == nil || read() != "checked 2026-10-19 "+digest+"\n" {
		t.Errorf("a main digest that is no digest: %v, the file %q", err, read())
	}
}

// The check after a merge vouches for main's files on its own day exactly when their addresses are the sources',
// whatever their notes say, and never rewrites a list whose notes alone differ. On Monday the UK and the EU each
// listed one address more; the merged files hold the check's notes, notes a reviewer corrected, or other
// addresses. The status lines are the README's form, over the SHA-256 of the files written out here. Made-up
// sources and addresses.
func TestTheCheckAfterAMergeVouchesForMainsAddressesWhateverTheirNotes(t *testing.T) {
	const (
		a = "0x1111111111111111111111111111111111111111"
		b = "0x2222222222222222222222222222222222222222"
		c = "0x3333333333333333333333333333333333333333"
		d = "0x4444444444444444444444444444444444444444"
		e = "0x5555555555555555555555555555555555555555"
		f = "0x6666666666666666666666666666666666666666"
		g = "0x7777777777777777777777777777777777777777"
		h = "0x8888888888888888888888888888888888888888"
	)
	ukBody, euBody := "<Designations>"+strings.Join([]string{b, c, f, g}, " ")+"</Designations>", "<export>"+d+" "+e+"</export>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sdn.zip":
			w.Write(zipped(t, sdnDoc("1", entry("GROUP", "", [2]string{"Digital Currency Address - ETH", a}))))
		case "/uk.xml":
			w.Write([]byte(ukBody))
		case "/eu.xml":
			w.Write([]byte(euBody))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	list := func(name, path string, lines ...string) string {
		return fmt.Sprintf("name: %s\nurl: %s%s\npublished: 2026-12-28\naddresses: %d\n%s\n", name, srv.URL, path, len(lines), strings.Join(lines, "\n"))
	}
	sha := func(files ...string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(files, "")))) }
	const found = " # found in the source on 2026-12-28"
	ofac := list("OFAC", "/sdn.zip", a+" # GROUP")
	uk := func(lines ...string) string {
		return list("UK", "/uk.xml", append([]string{b + " # X0001"}, lines...)...)
	}
	ukFound, euFound := uk(c+found, f+" # X0003", g+" # X0004"), list("EU", "/eu.xml", d+" # EU.1", e+found)
	proposed, before := sha(ofac, ukFound, euFound), strings.Repeat("e", 64)
	monday := "checked 2026-12-28 " + proposed + " main 2026-12-21 " + before + "\n"
	const today = "2026-12-30"
	for _, tc := range []struct {
		name    string
		uk, eu  string // main's files after the merge; ofac.txt is the source's in every row
		vouched string // the day main's files then have, "" for none
		same    bool   // the sources give main's own files, byte for byte
	}{
		{"merged as proposed", ukFound, euFound, today, true},
		{"the UK's note corrected", uk(c+" # X0002 A DESIGNATION", f+" # X0003", g+" # X0004"), euFound, today, true},
		{"both notes corrected", uk(c+" # X0002 A DESIGNATION", f+" # X0003", g+" # X0004"),
			list("EU", "/eu.xml", d+" # EU.1", e+" # EU.2 An entry"), today, true},
		{"an address the source does not list", uk(c+found, f+" # X0003", g+" # X0004", h+" # by hand"), euFound, "", false},
		{"an address of the source left out", ukFound, list("EU", "/eu.xml", d+" # EU.1"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{"ofac.txt": ofac, "uk.txt": tc.uk, "eu.txt": tc.eu, "checked": monday} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			main := sha(ofac, tc.uk, tc.eu)
			now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
			if _, err := run(context.Background(), dir, false, now, io.Discard); err != nil {
				t.Fatal(err)
			}
			var after []string
			for _, name := range denylist.Files {
				body, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				after = append(after, string(body))
			}
			if same := slices.Equal(after, []string{ofac, tc.uk, tc.eu}); same != tc.same {
				t.Fatalf("main's files kept: %v, want %v; the UK's and the EU's are\n%s\n%s", same, tc.same, after[1], after[2])
			}
			path := filepath.Join(dir, "checked")
			if err := writeStatus(path, dir, main, false, now); err != nil {
				t.Fatal(err)
			}
			line, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if want := "checked " + today + " " + sha(after...) + "\n"; string(line) != want {
				t.Fatalf("the status is %q, want %q", line, want)
			}
			status, err := denylist.ParseChecked(line)
			if err != nil {
				t.Fatal(err)
			}
			day := ""
			if on, ok := status.Vouches(main); ok {
				day = on.Format(time.DateOnly)
			}
			if day != tc.vouched {
				t.Fatalf("main's files are vouched for on %q, want %q", day, tc.vouched)
			}
		})
	}
}

// A source that cannot be read, or answers with something other than its list, fails the run and holds back its own
// list alone, whichever it is and however many fail: its file stays byte for byte, every other list is written, and
// the error and the summary name each source that failed and why. The ways to fail: an HTTP error (one with the
// list in its body too), an empty answer, an error page answered with 200 (one that names an address the file
// holds, so only the form refuses it), an SDN_XML.ZIP that is not one or holds a second file, a list in its form
// with no address, and one that drops to three of its five addresses; one that drops to four is written. Every
// source that answers adds an address, so a list held back without cause would show. Made-up sources, addresses
// and pages.
func TestASourceThatFailsHoldsBackItsOwnListAlone(t *testing.T) {
	addr := func(n int) string { return fmt.Sprintf("0x%040x", n) }
	ofac, uk, eu, added := []string{addr(0x11), addr(0x12), addr(0x13), addr(0x14), addr(0x15)}, []string{addr(0x31), addr(0x32), addr(0x33), addr(0x34), addr(0x35)},
		[]string{addr(0x41), addr(0x42), addr(0x43), addr(0x44), addr(0x45)}, addr(0x55)
	now := time.Date(2026, 10, 12, 6, 17, 0, 0, time.UTC)
	type answer struct {
		status int
		body   []byte
	}
	ok := func(body []byte) answer { return answer{http.StatusOK, body} }
	sdn := func(addrs ...string) string {
		var entries []string
		for i, a := range addrs {
			entries = append(entries, entry(fmt.Sprintf("GROUP %d", i), "", [2]string{"Digital Currency Address - ETH", a}))
		}
		return sdnDoc(fmt.Sprint(len(addrs)), entries...)
	}
	twoFiles := func() []byte {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for _, name := range []string{"SDN.XML", "README.TXT"} {
			w, err := z.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			w.Write([]byte(sdn(ofac...)))
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	// Each source adds one address to its list.
	good := map[string]answer{
		"/sdn.zip": ok(zipped(t, sdn(append(slices.Clone(ofac), added)...))),
		"/uk.xml":  ok([]byte("<Designations>" + strings.Join(append(slices.Clone(uk), added), " ") + "</Designations>")),
		"/eu.xml":  ok([]byte("<export>" + strings.Join(append(slices.Clone(eu), added), " ") + "</export>")),
	}
	page := func(a string) []byte {
		return []byte("<!DOCTYPE html><html><head><title>Service unavailable</title></head><body><p>Try again later. " +
			"Last search: " + a + "</p></body></html>")
	}
	const zipPath, ukPath, euPath = "/sdn.zip", "/uk.xml", "/eu.xml"
	ukOf := func(addrs ...string) []byte {
		return []byte("<Designations>" + strings.Join(addrs, " ") + "</Designations>")
	}
	euOf := func(addrs ...string) []byte { return []byte("<export>" + strings.Join(addrs, " ") + "</export>") }
	down := answer{http.StatusServiceUnavailable, []byte("try again later")}
	type held map[string]string // a list held back to what the error says of it
	for _, tc := range []struct {
		name    string
		answers map[string]answer   // what a source gives in place of its good answer
		held    held                // the lists held back
		wrote   map[string][]string // the lists written with other addresses than their good answer's
	}{
		{"every source answers its list", nil, nil, nil},
		{"OFAC answers 404", map[string]answer{zipPath: {http.StatusNotFound, []byte("404 page not found\n")}},
			held{"OFAC": "/sdn.zip: 404 Not Found"}, nil},
		{"OFAC answers 500 with its list", map[string]answer{zipPath: {http.StatusInternalServerError, good[zipPath].body}},
			held{"OFAC": "/sdn.zip: 500 Internal Server Error"}, nil},
		{"the UK answers 500 with its list", map[string]answer{ukPath: {http.StatusInternalServerError, good[ukPath].body}},
			held{"UK": "/uk.xml: 500 Internal Server Error"}, nil},
		{"the EU answers 503 with its list", map[string]answer{euPath: {http.StatusServiceUnavailable, good[euPath].body}},
			held{"EU": "/eu.xml: 503 Service Unavailable"}, nil},
		{"OFAC answers nothing", map[string]answer{zipPath: ok(nil)}, held{"OFAC": "/sdn.zip: an empty answer"}, nil},
		{"the UK answers nothing", map[string]answer{ukPath: ok(nil)}, held{"UK": "/uk.xml: an empty answer"}, nil},
		{"the EU answers nothing", map[string]answer{euPath: ok(nil)}, held{"EU": "/eu.xml: an empty answer"}, nil},
		{"OFAC answers an error page", map[string]answer{zipPath: ok(page(ofac[0]))}, held{"OFAC": "SDN_XML.ZIP: zip: not a valid zip file"}, nil},
		{"the UK answers an error page", map[string]answer{ukPath: ok(page(uk[0]))}, held{"UK": "no <Designations near the start"}, nil},
		{"the EU answers an error page", map[string]answer{euPath: ok(page(eu[0]))}, held{"EU": "no <export near the start"}, nil},
		{"OFAC's zip holds a second file", map[string]answer{zipPath: ok(twoFiles())},
			held{"OFAC": "SDN_XML.ZIP holds 2 files, not SDN.XML alone"}, nil},
		{"the EU's list holds no address", map[string]answer{euPath: ok(euOf())}, held{"EU": "/eu.xml: no address in EVM form at all"}, nil},
		{"OFAC's list drops to three of five", map[string]answer{zipPath: ok(zipped(t, sdn(ofac[:3]...)))},
			held{"OFAC": "the source lists 3 addresses against the file's 5"}, nil},
		{"the UK's list drops to three of five", map[string]answer{ukPath: ok(ukOf(uk[:3]...))},
			held{"UK": "the source lists 3 addresses against the file's 5"}, nil},
		{"the EU's list drops to three of five", map[string]answer{euPath: ok(euOf(eu[:3]...))},
			held{"EU": "the source lists 3 addresses against the file's 5"}, nil},
		{"the EU's list drops to four of five", map[string]answer{euPath: ok(euOf(eu[:4]...))}, nil, map[string][]string{"EU": eu[:4]}},
		{"OFAC and the UK are down", map[string]answer{zipPath: down, ukPath: down}, held{"OFAC": "/sdn.zip: 503", "UK": "/uk.xml: 503"}, nil},
		{"OFAC and the EU are down", map[string]answer{zipPath: down, euPath: down}, held{"OFAC": "/sdn.zip: 503", "EU": "/eu.xml: 503"}, nil},
		{"the UK and the EU are down", map[string]answer{ukPath: down, euPath: down}, held{"UK": "/uk.xml: 503", "EU": "/eu.xml: 503"}, nil},
		{"every source is down", map[string]answer{zipPath: down, ukPath: down, euPath: down},
			held{"OFAC": "/sdn.zip: 503", "UK": "/uk.xml: 503", "EU": "/eu.xml: 503"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ans, found := tc.answers[r.URL.Path]
				if !found {
					ans, found = good[r.URL.Path]
				}
				if !found {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(ans.status)
				w.Write(ans.body)
			}))
			defer srv.Close()
			dir := t.TempDir()
			lists := []struct {
				name, file, path string
				addrs            []string
			}{{"OFAC", "ofac.txt", zipPath, ofac}, {"UK", "uk.txt", ukPath, uk}, {"EU", "eu.txt", euPath, eu}}
			before := map[string][]byte{}
			for _, l := range lists {
				before[l.name] = []byte("name: " + l.name + "\nurl: " + srv.URL + l.path + "\npublished: 2026-10-08\naddresses: 5\n" +
					strings.Join(l.addrs, " # an entry\n") + " # an entry\n")
				if err := os.WriteFile(filepath.Join(dir, l.file), before[l.name], 0o644); err != nil {
					t.Fatal(err)
				}
			}
			summary := filepath.Join(t.TempDir(), "summary.md")
			_, err := fetch(context.Background(), dir, summary, false, now, io.Discard)
			if (err != nil) != (len(tc.held) > 0) {
				t.Fatalf("the run ended with %v; %d lists are to be held back", err, len(tc.held))
			}
			md, readErr := os.ReadFile(summary)
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, l := range lists {
				got, readErr := os.ReadFile(filepath.Join(dir, l.file))
				if readErr != nil {
					t.Fatal(readErr)
				}
				heading := "## " + l.name + "\n"
				if why, back := tc.held[l.name]; back {
					if !bytes.Equal(got, before[l.name]) {
						t.Errorf("%s was written:\n%s", l.file, got)
					}
					if !strings.Contains(err.Error(), l.name+": ") || !strings.Contains(err.Error(), why) {
						t.Errorf("the error says %q; want %s and %q", err, l.name, why)
					}
					if !strings.Contains(string(md), "## "+l.name+": held back\n") || !strings.Contains(string(md), why) ||
						strings.Contains(string(md), heading) {
						t.Errorf("the summary does not say %s was held back for %q:\n%s", l.name, why, md)
					}
					continue
				}
				want, change := append(slices.Clone(l.addrs), added), "- added `"+added+"`"
				if other, ok := tc.wrote[l.name]; ok {
					want, change = other, "- removed `"+l.addrs[4]+"`"
				}
				s, parseErr := denylist.Parse(got)
				if parseErr != nil || !slices.Equal(s.Addresses, want) {
					t.Errorf("%s holds %v (%v), want %v", l.file, s.Addresses, parseErr, want)
				}
				if !strings.Contains(string(md), heading) || !strings.Contains(string(md), change) {
					t.Errorf("the summary lacks %s's %s:\n%s", l.name, change, md)
				}
			}
		})
	}
}

// A run that cannot read its own list files is no check: it leaves no summary, by which the workflow knows a run
// that only lacked a source.
func TestARunWithoutItsListFilesLeavesNoSummary(t *testing.T) {
	summary := filepath.Join(t.TempDir(), "summary.md")
	if _, err := fetch(context.Background(), t.TempDir(), summary, false, time.Date(2026, 10, 12, 6, 17, 0, 0, time.UTC), io.Discard); err == nil {
		t.Error("a run without its list files succeeded")
	}
	if _, err := os.Stat(summary); !os.IsNotExist(err) {
		t.Errorf("the summary is there: %v", err)
	}
}

// No set of files ever has a day later than the last run that read each list it holds. Six weeks of checks: the
// EU's source is down for three while OFAC's list changes twice, main takes the first change in between, and the EU's
// source comes back with an address more. The same weeks run again with a note corrected in that merge: main then
// has no day until a check read all three. The lines follow the rule in docs/maintenance.md. Each is worked out
// by hand and checked against what the test saw each source give. Made-up sources and addresses.
func TestNoFilesHaveADayLaterThanTheLastReadOfEachListTheyHold(t *testing.T) {
	addr := func(n int) string { return fmt.Sprintf("0x%040x", n) }
	date := func(d int) time.Time { return time.Date(2026, 11, d, 6, 17, 0, 0, time.UTC) } // November's 30 days run on into December
	type week struct {
		day   int
		ofac  int  // how many addresses OFAC's source lists
		eu    int  // how many the EU's lists, 0 while it is down
		merge bool // main takes the files proposed, before the check
		line  string
	}
	for _, tc := range []struct {
		name    string
		correct bool // the reviewer corrects a note in the first merge
		weeks   []week
	}{
		// P1 and P2 are OFAC's first and second change; P3 has the EU's as well.
		{"merged as proposed", false, []week{
			{2, 5, 5, false, "checked 2026-11-02 A"},
			{9, 6, 0, false, "checked 2026-11-02 P1 main 2026-11-02 A"},
			{11, 6, 0, true, "checked 2026-11-02 P1"},
			{16, 7, 0, false, "checked 2026-11-02 P2 main 2026-11-02 P1"},
			{23, 7, 0, false, "checked 2026-11-02 P2 main 2026-11-02 P1"},
			{30, 7, 6, false, "checked 2026-11-30 P3 main 2026-11-02 P1"},
			{32, 7, 6, true, "checked 2026-12-02 P3"},
		}},
		{"merged with a note corrected", true, []week{
			{2, 5, 5, false, "checked 2026-11-02 A"},
			{9, 6, 0, false, "checked 2026-11-02 P1 main 2026-11-02 A"},
			{11, 6, 0, true, "checked 2026-11-02 P1 main 2026-11-02 A"}, // the line is about other files: main has no day
			{16, 7, 0, false, "checked 2026-11-02 P1 main 2026-11-02 A"},
			{23, 7, 0, false, "checked 2026-11-02 P1 main 2026-11-02 A"},
			{30, 7, 6, false, "checked 2026-11-30 P3"},
			{32, 7, 6, true, "checked 2026-12-02 P3"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var now week
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var addrs []string
				switch r.URL.Path {
				case "/sdn.zip":
					var entries []string
					for i := range now.ofac {
						entries = append(entries, entry(fmt.Sprintf("GROUP %d", i), "", [2]string{"Digital Currency Address - ETH", addr(0x100 + i)}))
					}
					w.Write(zipped(t, sdnDoc(fmt.Sprint(len(entries)), entries...)))
					return
				case "/uk.xml":
					w.Write([]byte("<Designations>" + addr(0x200) + "</Designations>"))
					return
				}
				if now.eu == 0 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				for i := range now.eu {
					addrs = append(addrs, addr(0x300+i))
				}
				w.Write([]byte("<export>" + strings.Join(addrs, " ") + "</export>"))
			}))
			defer srv.Close()
			main, status := map[string]string{}, filepath.Join(t.TempDir(), "checked")
			list := func(name, path string, from, n int, note string) string {
				b := fmt.Sprintf("name: %s\nurl: %s%s\npublished: 2026-10-30\naddresses: %d\n", name, srv.URL, path, n)
				for i := range n {
					b += addr(from+i) + strings.ReplaceAll(note, "%d", fmt.Sprint(i)) + "\n"
				}
				return b
			}
			main["ofac.txt"], main["uk.txt"], main["eu.txt"] = list("OFAC", "/sdn.zip", 0x100, 5, " # GROUP %d"),
				list("UK", "/uk.xml", 0x200, 1, " # X"), list("EU", "/eu.xml", 0x300, 5, " # EU")
			sum := func(files map[string]string) string {
				return fmt.Sprintf("%x", sha256.Sum256([]byte(files["ofac.txt"]+files["uk.txt"]+files["eu.txt"])))
			}
			type held struct{ file, body string }
			lastRead := map[held]time.Time{}                                       // the last run whose source gave this list
			filesOf, nameOf := map[string]map[string]string{}, map[string]string{} // by digest: the files, and their name above
			proposed, named := main, 0
			for _, now = range tc.weeks {
				if now.merge {
					main = map[string]string{"ofac.txt": proposed["ofac.txt"], "uk.txt": proposed["uk.txt"], "eu.txt": proposed["eu.txt"]}
					if tc.correct && now.eu == 0 {
						main["ofac.txt"] = strings.Replace(main["ofac.txt"], "GROUP 5", "GROUP 5, corrected", 1)
						if main["ofac.txt"] == proposed["ofac.txt"] {
							t.Fatal("no note was corrected")
						}
					}
				}
				dir, today := t.TempDir(), date(now.day)
				for name, body := range main {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				_, err := run(context.Background(), dir, false, today, io.Discard)
				if (err != nil) != (now.eu == 0) {
					t.Fatalf("%s: the run ended with %v", today.Format(time.DateOnly), err)
				}
				proposed = map[string]string{}
				for _, name := range denylist.Files {
					body, err := os.ReadFile(filepath.Join(dir, name))
					if err != nil {
						t.Fatal(err)
					}
					proposed[name] = string(body)
					if name != "eu.txt" || now.eu > 0 {
						lastRead[held{name, string(body)}] = today
					}
				}
				filesOf[sum(main)], filesOf[sum(proposed)] = main, proposed
				if err := writeStatus(status, dir, sum(main), now.eu == 0, today); err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(status)
				if err != nil {
					t.Fatal(err)
				}
				line := strings.TrimSuffix(string(b), "\n")
				st, err := denylist.ParseChecked(b)
				if err != nil {
					t.Fatal(err)
				}
				if _, seen := nameOf[st.Digest]; !seen {
					nameOf[st.Digest] = []string{"A", "P1", "P2", "P3"}[min(named, 3)]
					if tc.correct && named == 2 {
						nameOf[st.Digest] = "P3" // P2 is never on a line: main has no day to give it
					}
					named++
				}
				for d, name := range nameOf {
					line = strings.ReplaceAll(line, d, name)
				}
				if line != now.line {
					t.Errorf("%s: the status is %q, want %q", today.Format(time.DateOnly), line, now.line)
				}
				days := 0
				for d, files := range filesOf {
					day, vouched := st.Vouches(d)
					if !vouched {
						continue
					}
					days++
					for name, body := range files {
						if last, read := lastRead[held{name, body}]; !read || day.After(last) {
							t.Errorf("%s: files have the day %s, and their %s was last read on %s (%v)", today.Format(time.DateOnly),
								day.Format(time.DateOnly), name, last.Format(time.DateOnly), read)
						}
					}
				}
				if days == 0 {
					t.Errorf("%s: no files have a day", today.Format(time.DateOnly))
				}
			}
		})
	}
}
