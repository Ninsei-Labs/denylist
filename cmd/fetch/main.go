// Command fetch writes the lists of this repository from their sources: ofac.txt from OFAC's list of
// Specially Designated Nationals, uk.txt and eu.txt from every address in EVM form the UK Sanctions List and
// the EU's consolidated list write in their free text. Run from the repository's root. Each address keeps the
// note it had (the designation it comes from, kept by hand when a change is reviewed); a new one is noted
// with the day it was found. With -summary it writes, as Markdown, every address added and removed with its
// source, the body of the pull request the weekly workflow opens. With -check it writes nothing and fails
// when a list differs from its source. With -status it reads no source: it writes the status of today's check
// to the file named (denylist.Next), from the files in -dir, main's digest given with -main, and the status
// the file held; with -partial too, that of a check in which a source failed (denylist.NextPartial).
//
// A source that cannot be read, reads in a form other than the one expected, or lists a fifth fewer
// addresses than the file holds holds back its own list: the file stays as it was, never written as a list of
// fewer or no addresses. The other lists are written, and the run fails, naming each source that did.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ninsei-Labs/denylist"
)

func main() {
	check := flag.Bool("check", false, "write nothing; fail when a list differs from its source")
	dir := flag.String("dir", ".", "the directory of the list files")
	summary := flag.String("summary", "", "write every change, as Markdown, to this file")
	status := flag.String("status", "", "write the status of today's check to this file, reading no source")
	mainDigest := flag.String("main", "", "with -status: the digest of main's list files")
	partial := flag.Bool("partial", false, "with -status: a source failed, so the day does not move")
	flag.Parse()
	if *status != "" {
		if err := writeStatus(*status, *dir, *mainDigest, *partial, time.Now().UTC()); err != nil {
			fmt.Fprintln(os.Stderr, "fetch: "+err.Error())
			os.Exit(1)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	changes, err := fetch(ctx, *dir, *summary, *check, time.Now().UTC(), os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fetch: "+err.Error())
		os.Exit(1) //nolint:gocritic // Exiting the process releases the timeout and all requests; no persistent work is deferred.
	}
	if len(changes) > 0 && *check {
		fmt.Println("the lists differ from their sources: run go run ./cmd/fetch and propose the change")
		os.Exit(1)
	}
}

// fetch runs one check and writes its summary to the file summary names, "" for none, also when a source failed:
// the summary then says which list was held back and why.
func fetch(ctx context.Context, dir, summary string, check bool, now time.Time, out io.Writer) ([]change, error) {
	changes, err := run(ctx, dir, check, now, out)
	if summary != "" && (err == nil || len(changes) > 0) {
		err = errors.Join(err, os.WriteFile(summary, []byte(markdown(changes)), 0o644)) //nolint:gosec // The summary contains public sanctions-list changes and is intended to be readable.
	}
	return changes, err
}

// writeStatus writes the status of a check on the day of now to path: the digest of the list files in dir, as
// the sources gave them, and while main's (mainDigest) differ, the last day those were vouched for, carried
// from the status path held. A status that cannot be read carries nothing. After a partial check, one in which a
// source failed, the files have the day main's had, and with no such day path stays as it was.
func writeStatus(path, dir, mainDigest string, partial bool, now time.Time) error {
	if len(mainDigest) != 64 || strings.Trim(mainDigest, "0123456789abcdef") != "" {
		return fmt.Errorf("-main %q is not a digest", mainDigest)
	}
	var files [][]byte
	for _, name := range denylist.Files {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // The operator chooses the list directory; names come from denylist.Files.
		if err != nil {
			return err
		}
		files = append(files, b)
	}
	var prev denylist.Status
	if b, err := os.ReadFile(path); err == nil { //nolint:gosec // The status path is an operator-supplied output file, read to carry its prior status.
		prev, _ = denylist.ParseChecked(b)
	}
	next := denylist.Next(prev, now.UTC().Truncate(24*time.Hour), denylist.Digest(files...), mainDigest)
	if partial {
		var ok bool
		if next, ok = denylist.NextPartial(prev, denylist.Digest(files...), mainDigest); !ok {
			return nil
		}
	}
	return os.WriteFile(path, []byte(next.String()+"\n"), 0o644) //nolint:gosec // The published status contains only dates and public list digests.
}

// change is what a source holds now against its file: the addresses added, with their notes, and removed; or why
// its list was held back.
type change struct {
	name           string
	added, removed []string
	notes          map[string]string
	held           error
}

// minShare is the least share of a file's addresses a source may list: a sharper drop is a source that
// changed its form, or a mistake, until a person says otherwise.
const minShare = 0.8

// run reads every source and checks each against its file before it writes any file. A source that fails leaves its
// own file as it was; the changed lists of the others are written, and the error names every source that failed.
func run(ctx context.Context, dir string, check bool, now time.Time, out io.Writer) ([]change, error) {
	have, err := denylist.Read(dir)
	if err != nil {
		return nil, err
	}
	var changes []change
	var failed []error
	type write struct {
		path string
		b    []byte
	}
	var writes []write
	for i, s := range have {
		path := filepath.Join(dir, denylist.Files[i])
		old, err := os.ReadFile(path) //nolint:gosec // The operator chooses the directory; the filename comes from denylist.Files.
		if err != nil {
			return nil, err
		}
		notes := notesOf(old)
		read, published, err := readSource(ctx, s)
		if err == nil && float64(len(read)) < minShare*float64(len(s.Addresses)) {
			err = fmt.Errorf("the source lists %d addresses against the file's %d: a drop this sharp is checked by hand",
				len(read), len(s.Addresses))
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", s.Name, err))
			changes = append(changes, change{name: s.Name, held: err})
			fmt.Fprintf(out, "%s: held back\n", s.Name) //nolint:errcheck // Progress output is advisory; the returned error says why the list was held back.
			continue
		}
		c := change{name: s.Name, notes: map[string]string{}}
		c.added, c.removed = diff(s.Addresses, slices.Sorted(maps(read)))
		for _, a := range c.added {
			c.notes[a] = read[a]
			if c.notes[a] == "" {
				c.notes[a] = "found in the source on " + now.Format(time.DateOnly)
			}
		}
		if len(c.added)+len(c.removed) == 0 {
			fmt.Fprintf(out, "%s: the same %d addresses\n", s.Name, len(s.Addresses)) //nolint:errcheck // Progress output is advisory; source reads and list writes determine success.
			continue
		}
		changes = append(changes, c)
		fmt.Fprintf(out, "%s: %d added, %d removed\n", s.Name, len(c.added), len(c.removed)) //nolint:errcheck // Progress output is advisory; the returned changes produce the checked summary file.
		for a, n := range read {
			if n == "" {
				read[a] = notes[a]
			}
			if read[a] == "" {
				read[a] = c.notes[a]
			}
		}
		if published == "" {
			published = now.Format(time.DateOnly)
		}
		writes = append(writes, write{path, file(s, published, read)})
	}
	if check {
		return changes, errors.Join(failed...)
	}
	for _, w := range writes {
		if err := os.WriteFile(w.path, w.b, 0o644); err != nil { //nolint:gosec // Sanctions lists are public files consumed by other readers.
			return nil, err
		}
	}
	return changes, errors.Join(failed...)
}

// readSource reads a list's source: each address in EVM form with its note (OFAC's names the entries that list
// it; the UK's and the EU's give none, so a file's own notes stay), and the date the source gives itself, ""
// when it gives none.
func readSource(ctx context.Context, s denylist.Source) (map[string]string, string, error) {
	switch s.Name {
	case "OFAC":
		zipped, err := get(ctx, s.URL)
		if err != nil {
			return nil, "", err
		}
		doc, err := unzipSDN(zipped)
		if err != nil {
			return nil, "", err
		}
		sdn, err := readSDN(bytes.NewReader(doc))
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", s.URL, err)
		}
		read := map[string]string{}
		for a, names := range sdn.names {
			read[a] = strings.Join(names, "; ")
		}
		return read, sdn.published, nil
	case "UK", "EU":
		b, err := get(ctx, s.URL)
		if err != nil {
			return nil, "", err
		}
		if !bytes.Contains(b[:min(len(b), 4096)], []byte(rootOf[s.Name])) {
			return nil, "", fmt.Errorf("%s: no %s near the start: not the file it was", s.URL, rootOf[s.Name])
		}
		found := evmIn(b)
		if len(found) == 0 {
			return nil, "", fmt.Errorf("%s: no address in EVM form at all: its format may have changed", s.URL)
		}
		read := map[string]string{}
		for _, a := range found {
			read[a] = ""
		}
		return read, "", nil
	}
	return nil, "", fmt.Errorf("no source named %s", s.Name)
}

func maps(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// notesOf is each address's note in a list file, the text after its #.
func notesOf(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "0x") {
			continue
		}
		a, note, _ := strings.Cut(line, "#")
		out[strings.TrimSpace(a)] = strings.TrimSpace(note)
	}
	return out
}

// header is each list file's opening comment: what the list is, how it is written, and its source's terms.
var header = map[string]string{
	"OFAC": `# OFAC's list of Specially Designated Nationals: every "Digital Currency Address" of any coin whose value
# is an address in EVM form, lower-cased, with the entries that list it. Written by go run ./cmd/fetch from
# the file below; do not edit by hand. Source: U.S. Department of the Treasury, Office of Foreign Assets
# Control; a work of the US government, in the public domain.
`,
	"UK": `# The UK Sanctions List (FCDO), which binds operators in the UK and UK persons anywhere: the addresses in
# EVM form its designations give. The file writes them only in free text (OtherInformation), several ways;
# go run ./cmd/fetch finds them, and each note names the designation it comes from, kept by hand.
# Contains public sector information licensed under the Open Government Licence v3.0.
`,
	"EU": `# The EU's consolidated list of financial sanctions, which binds operators in the EU, EU nationals
# anywhere and business done in the EU: the addresses in EVM form its entries give. The file writes them
# only in free text (remark); go run ./cmd/fetch finds them, and each note names the entry it comes from,
# kept by hand. Source: European Commission, Consolidated list of persons, groups and entities subject to EU
# financial sanctions; reused under the Commission's reuse policy, with the source acknowledged.
`,
}

// file is a list file as denylist.Parse reads it: the header, then each address with its note.
func file(s denylist.Source, published string, read map[string]string) []byte {
	var b strings.Builder
	b.WriteString(header[s.Name])
	fmt.Fprintf(&b, "name: %s\nurl: %s\npublished: %s\naddresses: %d\n\n", s.Name, s.URL, published, len(read))
	for _, a := range slices.Sorted(maps(read)) {
		if read[a] == "" {
			fmt.Fprintln(&b, a)
			continue
		}
		fmt.Fprintf(&b, "%s # %s\n", a, read[a])
	}
	return []byte(b.String())
}

// markdown is every change, and every list held back, as a pull request's body says it.
func markdown(changes []change) string {
	held := 0
	for _, c := range changes {
		if c.held != nil {
			held++
		}
	}
	var b strings.Builder
	switch {
	case len(changes) == 0:
		return "The lists are the same as their sources.\n"
	case held == len(changes):
		b.WriteString("No list whose source could be read has changed.\n")
	default:
		b.WriteString("The lists as their sources give them now. Review each address added (its note says where it\n")
		b.WriteString("comes from; correct a note by hand where it should name the designation) and each removed before\n")
		b.WriteString("merging: readers use the lists of main as they are.\n")
	}
	if held > 0 {
		b.WriteString("\nNot every source gave its list. A list held back is as main has it, and the day of the check does not\n")
		b.WriteString("move until a run has read all three.\n")
	}
	if held > 0 && held < len(changes) {
		b.WriteString("If you correct a note here before merging, main has no day of the check until then: start the workflow\n")
		b.WriteString("by hand once every source can be read.\n")
	}
	for _, c := range changes {
		if c.held != nil {
			// Indented, the source's own words in the reason stay plain text.
			fmt.Fprintf(&b, "\n## %s: held back\n\n    %s\n", c.name, strings.ReplaceAll(c.held.Error(), "\n", "\n    "))
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n", c.name)
		for _, a := range c.added {
			fmt.Fprintf(&b, "- added `%s`: %s\n", a, c.notes[a])
		}
		for _, a := range c.removed {
			fmt.Fprintf(&b, "- removed `%s`\n", a)
		}
	}
	return b.String()
}

// rootOf is how each file opens, so that an error page answered with 200 is not read as a list.
var rootOf = map[string]string{"UK": "<Designations", "EU": "<export"}

// diff is what read holds that have does not, and what have holds that read does not.
func diff(have, read []string) (added, removed []string) {
	for _, a := range read {
		if !slices.Contains(have, a) {
			added = append(added, a)
		}
	}
	for _, a := range have {
		if !slices.Contains(read, a) {
			removed = append(removed, a)
		}
	}
	return added, removed
}

// sourceTimeout is the most one source may take: all three, each at its longest, fit in the run's ten minutes, so
// sources that hang do not hold back the list of one that answers.
const sourceTimeout = 3 * time.Minute

// get reads a source whole. OFAC answers an unknown file with 200 and nothing, so an empty body is an error.
func get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// OFAC refuses a request without one.
	req.Header.Set("User-Agent", "Ninsei-Labs denylist fetch")
	resp, err := (&http.Client{Timeout: sourceTimeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // ReadAll reports body failures; closing a read-only response is cleanup.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err == nil && len(b) == 0 {
		err = errors.New("an empty answer")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	return b, nil
}

// unzipSDN is the one member of OFAC's SDN_XML.ZIP, SDN.XML.
func unzipSDN(b []byte) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("SDN_XML.ZIP: %w", err)
	}
	if len(z.File) != 1 || z.File[0].Name != "SDN.XML" {
		return nil, fmt.Errorf("SDN_XML.ZIP holds %d files, not SDN.XML alone", len(z.File))
	}
	f, err := z.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // ZIP reads report corruption; closing the in-memory member is cleanup.
	return io.ReadAll(f)
}

// sdnNamespace is the namespace of SDN.XML since 2024-05-07. Another one is another format, unknown.
const sdnNamespace = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML"

// sdnList is what fetch takes of SDN.XML: the publication's date, and each address in EVM form with the
// names of the entries that list it.
type sdnList struct {
	published string
	names     map[string][]string
}

// readSDN reads SDN.XML to its end: every "Digital Currency Address" of any coin whose value is an address
// in EVM form, lower-cased (OFAC tags some only USDT, USDC, ARB or BSC; the node's check is by address).
// The publication must say its date and count its entries, and the count must be the entries read; at least
// one digital currency address must be there, of any chain. Otherwise the file is not the one expected.
func readSDN(r io.Reader) (sdnList, error) {
	l := sdnList{names: map[string][]string{}}
	d := xml.NewDecoder(r)
	entries, count, digital := 0, -1, 0
	root := false
	for {
		tok, err := d.Token()
		if err == io.EOF { //nolint:errorlint // Only the XML decoder's exact end-of-document sentinel is success; wrapped read errors must fail.
			break
		}
		if err != nil {
			return sdnList{}, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch {
		case !root:
			if se.Name.Local != "sdnList" || se.Name.Space != sdnNamespace {
				return sdnList{}, fmt.Errorf("the document is %s in %q, not sdnList in %s", se.Name.Local, se.Name.Space, sdnNamespace)
			}
			root = true
		case se.Name.Local == "publshInformation": // sic
			var p struct {
				Date  string `xml:"Publish_Date"`
				Count string `xml:"Record_Count"`
			}
			if err := d.DecodeElement(&p, &se); err != nil {
				return sdnList{}, err
			}
			day, err := time.Parse("01/02/2006", strings.TrimSpace(p.Date))
			if err != nil {
				return sdnList{}, fmt.Errorf("the publication's date %q: %w", p.Date, err)
			}
			if count, err = strconv.Atoi(strings.TrimSpace(p.Count)); err != nil {
				return sdnList{}, fmt.Errorf("the publication's count %q: %w", p.Count, err)
			}
			l.published = day.Format(time.DateOnly)
		case se.Name.Local == "sdnEntry":
			var e struct {
				First string `xml:"firstName"`
				Last  string `xml:"lastName"`
				IDs   []struct {
					Type   string `xml:"idType"`
					Number string `xml:"idNumber"`
				} `xml:"idList>id"`
			}
			if err := d.DecodeElement(&e, &se); err != nil {
				return sdnList{}, err
			}
			entries++
			name := strings.Join(strings.Fields(e.Last), " ")
			if f := strings.Join(strings.Fields(e.First), " "); f != "" {
				name += ", " + f
			}
			for _, id := range e.IDs {
				if !strings.HasPrefix(id.Type, "Digital Currency Address") {
					continue
				}
				digital++
				a := strings.ToLower(strings.TrimSpace(id.Number))
				if evmForm.MatchString(a) && !slices.Contains(l.names[a], name) {
					l.names[a] = append(l.names[a], name)
				}
			}
		}
	}
	switch {
	case !root:
		return sdnList{}, errors.New("no document")
	case l.published == "" || count < 0:
		return sdnList{}, errors.New("no publication date or count")
	case count != entries:
		return sdnList{}, fmt.Errorf("the publication counts %d entries and the file holds %d", count, entries)
	case digital == 0:
		return sdnList{}, errors.New("no digital currency address of any chain: the format may have changed")
	case len(l.names) == 0:
		return sdnList{}, errors.New("no address in EVM form")
	}
	return l, nil
}

var (
	evmForm = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	evmText = regexp.MustCompile(`0x[0-9a-fA-F]{40}`)
)

// evmIn is every address in EVM form written anywhere in a file, lower-cased, sorted, each once: the UK and
// EU lists give them in free text, several ways. A longer run of hex digits (a transaction hash) is none.
func evmIn(b []byte) []string {
	var out []string
	for _, m := range evmText.FindAllIndex(b, -1) {
		if m[0] > 0 && word(b[m[0]-1]) || m[1] < len(b) && word(b[m[1]]) {
			continue
		}
		out = append(out, strings.ToLower(string(b[m[0]:m[1]])))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func word(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
