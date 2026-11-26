package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Graph struct {
	Version int              `json:"version"`
	Nodes   map[string]*Node `json:"nodes"`
	Edges   []Edge           `json:"edges"`
}

type Node struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Body      string   `json:"body"`
	Keywords  []string `json:"keywords"`
	Refs      []string `json:"refs,omitempty"`
	UpdatedAt string   `json:"updated_at"`
}

type Edge struct {
	From string `json:"from"`
	Rel  string `json:"rel"`
	To   string `json:"to"`
}

type Match struct {
	Node  *Node `json:"node"`
	Score int   `json:"score"`
}

type Hop struct {
	Depth int    `json:"depth"`
	Via   string `json:"via,omitempty"`
	Node  *Node  `json:"node"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("agk", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbPath := fs.String("db", "", "graph json path")
	asJSON := fs.Bool("json", false, "json output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		printUsage(out)
		return nil
	}

	path := *dbPath
	if path == "" {
		path = defaultDBPath()
	}

	cmd, cmdArgs := rest[0], rest[1:]
	switch cmd {
	case "help", "-h", "--help":
		printUsage(out)
		return nil
	case "list", "ls":
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		return cmdList(g, *asJSON, out)
	case "keywords", "kw":
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		return cmdKeywords(g, *asJSON, out)
	case "get":
		if len(cmdArgs) != 1 {
			return errors.New("usage: get <id>")
		}
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		return cmdGet(g, cmdArgs[0], *asJSON, out)
	case "add":
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		if err := cmdAdd(g, cmdArgs, *asJSON, out); err != nil {
			return err
		}
		return saveGraph(path, g)
	case "update":
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		if err := cmdUpdate(g, cmdArgs, *asJSON, out); err != nil {
			return err
		}
		return saveGraph(path, g)
	case "delete", "rm":
		if len(cmdArgs) != 1 {
			return errors.New("usage: delete <id>")
		}
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		if err := cmdDelete(g, cmdArgs[0], *asJSON, out); err != nil {
			return err
		}
		return saveGraph(path, g)
	case "link":
		if len(cmdArgs) != 3 {
			return errors.New("usage: link <from> <rel> <to>")
		}
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		if err := cmdLink(g, cmdArgs[0], cmdArgs[1], cmdArgs[2], *asJSON, out); err != nil {
			return err
		}
		return saveGraph(path, g)
	case "unlink":
		if len(cmdArgs) != 3 {
			return errors.New("usage: unlink <from> <rel> <to>")
		}
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		if err := cmdUnlink(g, cmdArgs[0], cmdArgs[1], cmdArgs[2], *asJSON, out); err != nil {
			return err
		}
		return saveGraph(path, g)
	case "query", "search":
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		return cmdQuery(g, cmdArgs, *asJSON, out)
	case "traverse", "walk":
		g, err := loadGraph(path)
		if err != nil {
			return err
		}
		return cmdTraverse(g, cmdArgs, *asJSON, out)
	default:
		return fmt.Errorf("unknown command %q (run 'help')", cmd)
	}
}

func printUsage(out io.Writer) {
	fmt.Fprintln(out, `agk [-db path] [-json] <command> [args]
  list | keywords
  get <id>
  add -id <id> -title <title> -body <body> [-kw a,b] [-refs f1,f2] [-links rel:to,...]
  update <id> [-title ...] [-body ...] [-kw ...] [-add-kw ...] [-rm-kw ...] [-refs ...] [-add-refs ...] [-rm-refs ...]
  delete <id>
  link <from> <rel> <to>
  unlink <from> <rel> <to>
  query <term...> [-depth N]
  traverse <id|keyword> [-depth N]`)
}

func defaultDBPath() string {
	if _, err := os.Stat(filepath.Join(".agk", "graph.json")); err == nil {
		return filepath.Join(".agk", "graph.json")
	}
	if _, err := os.Stat("graph.json"); err == nil {
		return "graph.json"
	}
	if info, err := os.Stat(".agk"); err == nil && info.IsDir() {
		return filepath.Join(".agk", "graph.json")
	}
	return "graph.json"
}

func loadGraph(path string) (*Graph, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Graph{Version: 1, Nodes: map[string]*Node{}, Edges: []Edge{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var g Graph
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if g.Version == 0 {
		g.Version = 1
	}
	if g.Nodes == nil {
		g.Nodes = map[string]*Node{}
	}
	if g.Edges == nil {
		g.Edges = []Edge{}
	}
	return &g, nil
}

func saveGraph(path string, g *Graph) error {
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].Rel != g.Edges[j].Rel {
			return g.Edges[i].Rel < g.Edges[j].Rel
		}
		return g.Edges[i].To < g.Edges[j].To
	})
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cmdList(g *Graph, asJSON bool, out io.Writer) error {
	ids := sortedIDs(g.Nodes)
	if asJSON {
		nodes := make([]*Node, 0, len(ids))
		for _, id := range ids {
			nodes = append(nodes, g.Nodes[id])
		}
		return writeJSON(out, nodes)
	}
	if len(ids) == 0 {
		fmt.Fprintln(out, "(empty)")
		return nil
	}
	for _, id := range ids {
		n := g.Nodes[id]
		fmt.Fprintf(out, "%s | %s | kw: %s\n", n.ID, n.Title, strings.Join(n.Keywords, ", "))
	}
	return nil
}

func cmdKeywords(g *Graph, asJSON bool, out io.Writer) error {
	counts := map[string]int{}
	for _, n := range g.Nodes {
		for _, k := range n.Keywords {
			counts[k]++
		}
	}
	if asJSON {
		return writeJSON(out, counts)
	}
	type kv struct {
		K string
		N int
	}
	items := make([]kv, 0, len(counts))
	for k, n := range counts {
		items = append(items, kv{k, n})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].N != items[j].N {
			return items[i].N > items[j].N
		}
		return items[i].K < items[j].K
	})
	for _, it := range items {
		fmt.Fprintf(out, "%s (%d)\n", it.K, it.N)
	}
	return nil
}

func cmdGet(g *Graph, id string, asJSON bool, out io.Writer) error {
	n, ok := g.Nodes[id]
	if !ok {
		return fmt.Errorf("node %q not found", id)
	}
	var outgoing, incoming []Edge
	for _, e := range g.Edges {
		if e.From == id {
			outgoing = append(outgoing, e)
		}
		if e.To == id {
			incoming = append(incoming, e)
		}
	}
	if asJSON {
		return writeJSON(out, map[string]any{"node": n, "out": outgoing, "in": incoming})
	}
	fmt.Fprintf(out, "[%s] %s\n", n.ID, n.Title)
	fmt.Fprintf(out, "keywords: %s\n", strings.Join(n.Keywords, ", "))
	if len(n.Refs) > 0 {
		fmt.Fprintf(out, "refs: %s\n", strings.Join(n.Refs, ", "))
	}
	fmt.Fprintf(out, "updated: %s\n", n.UpdatedAt)
	fmt.Fprintf(out, "\n%s\n", n.Body)
	if len(outgoing) > 0 || len(incoming) > 0 {
		fmt.Fprintln(out, "\nlinks:")
		for _, e := range outgoing {
			fmt.Fprintf(out, "  -> %s -> %s\n", e.Rel, e.To)
		}
		for _, e := range incoming {
			fmt.Fprintf(out, "  <- %s <- %s\n", e.Rel, e.From)
		}
	}
	return nil
}

func cmdAdd(g *Graph, args []string, asJSON bool, out io.Writer) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.String("id", "", "node id")
	title := fs.String("title", "", "node title")
	body := fs.String("body", "", "node body")
	kw := fs.String("kw", "", "comma-separated keywords")
	refs := fs.String("refs", "", "comma-separated refs")
	links := fs.String("links", "", "comma-separated rel:target edges")
	if err := fs.Parse(args); err != nil {
		return err
	}
	nid := strings.TrimSpace(*id)
	if nid == "" || strings.TrimSpace(*title) == "" {
		return errors.New("add requires -id and -title")
	}
	if _, exists := g.Nodes[nid]; exists {
		return fmt.Errorf("node %q already exists", nid)
	}
	var newEdges []Edge
	for _, spec := range splitCSV(*links, false) {
		parts := strings.SplitN(spec, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("invalid link %q (expected rel:target)", spec)
		}
		if _, ok := g.Nodes[parts[1]]; !ok && parts[1] != nid {
			return fmt.Errorf("link target %q not found", parts[1])
		}
		newEdges = append(newEdges, Edge{From: nid, Rel: parts[0], To: parts[1]})
	}
	n := &Node{
		ID:        nid,
		Title:     strings.TrimSpace(*title),
		Body:      strings.TrimSpace(*body),
		Keywords:  splitCSV(*kw, true),
		Refs:      splitCSV(*refs, false),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	g.Nodes[nid] = n
	for _, e := range newEdges {
		addEdge(g, e)
	}
	if asJSON {
		return writeJSON(out, n)
	}
	fmt.Fprintf(out, "added %s\n", nid)
	return nil
}

func cmdUpdate(g *Graph, args []string, asJSON bool, out io.Writer) error {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: update <id> [-title ...] [-body ...] [-kw ...] [-add-kw ...] [-rm-kw ...] [-refs ...] [-add-refs ...] [-rm-refs ...]")
	}
	id := args[0]
	n, ok := g.Nodes[id]
	if !ok {
		return fmt.Errorf("node %q not found", id)
	}
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	title := fs.String("title", "", "")
	body := fs.String("body", "", "")
	kw := fs.String("kw", "", "")
	addKW := fs.String("add-kw", "", "")
	rmKW := fs.String("rm-kw", "", "")
	refs := fs.String("refs", "", "")
	addRefs := fs.String("add-refs", "", "")
	rmRefs := fs.String("rm-refs", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if len(setFlags) == 0 {
		return errors.New("no update flags provided")
	}
	if setFlags["title"] {
		t := strings.TrimSpace(*title)
		if t == "" {
			return errors.New("title cannot be empty")
		}
		n.Title = t
	}
	if setFlags["body"] {
		n.Body = strings.TrimSpace(*body)
	}
	if setFlags["kw"] {
		n.Keywords = splitCSV(*kw, true)
	}
	if setFlags["add-kw"] {
		n.Keywords = mergeUnique(n.Keywords, splitCSV(*addKW, true))
	}
	if setFlags["rm-kw"] {
		n.Keywords = removeItems(n.Keywords, splitCSV(*rmKW, true))
	}
	if setFlags["refs"] {
		n.Refs = splitCSV(*refs, false)
	}
	if setFlags["add-refs"] {
		n.Refs = mergeUnique(n.Refs, splitCSV(*addRefs, false))
	}
	if setFlags["rm-refs"] {
		n.Refs = removeItems(n.Refs, splitCSV(*rmRefs, false))
	}
	n.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if asJSON {
		return writeJSON(out, n)
	}
	fmt.Fprintf(out, "updated %s\n", id)
	return nil
}

func cmdDelete(g *Graph, id string, asJSON bool, out io.Writer) error {
	if _, ok := g.Nodes[id]; !ok {
		return fmt.Errorf("node %q not found", id)
	}
	delete(g.Nodes, id)
	kept := make([]Edge, 0, len(g.Edges))
	removed := 0
	for _, e := range g.Edges {
		if e.From == id || e.To == id {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	g.Edges = kept
	if asJSON {
		return writeJSON(out, map[string]any{"deleted": id, "edges_removed": removed})
	}
	fmt.Fprintf(out, "deleted %s (%d edges removed)\n", id, removed)
	return nil
}

func cmdLink(g *Graph, from, rel, to string, asJSON bool, out io.Writer) error {
	if _, ok := g.Nodes[from]; !ok {
		return fmt.Errorf("node %q not found", from)
	}
	if _, ok := g.Nodes[to]; !ok {
		return fmt.Errorf("node %q not found", to)
	}
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return errors.New("relation cannot be empty")
	}
	e := Edge{From: from, Rel: rel, To: to}
	added := addEdge(g, e)
	if asJSON {
		return writeJSON(out, map[string]any{"edge": e, "added": added})
	}
	if !added {
		fmt.Fprintf(out, "exists %s -> %s -> %s\n", from, rel, to)
		return nil
	}
	fmt.Fprintf(out, "linked %s -> %s -> %s\n", from, rel, to)
	return nil
}

func cmdUnlink(g *Graph, from, rel, to string, asJSON bool, out io.Writer) error {
	idx := -1
	for i, e := range g.Edges {
		if e.From == from && e.Rel == rel && e.To == to {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("edge %s -> %s -> %s not found", from, rel, to)
	}
	g.Edges = slices.Delete(g.Edges, idx, idx+1)
	if asJSON {
		return writeJSON(out, map[string]any{"unlinked": Edge{From: from, Rel: rel, To: to}})
	}
	fmt.Fprintf(out, "unlinked %s -> %s -> %s\n", from, rel, to)
	return nil
}

func cmdQuery(g *Graph, args []string, asJSON bool, out io.Writer) error {
	depth, terms, err := parseDepthAndTerms(args, 0)
	if err != nil {
		return err
	}
	if len(terms) == 0 {
		return errors.New("usage: query <term...> [-depth N]")
	}
	matches := searchNodes(g, terms)
	if depth > 0 && len(matches) > 0 {
		seeds := make([]string, len(matches))
		for i, m := range matches {
			seeds[i] = m.Node.ID
		}
		hops := bfs(g, seeds, depth)
		if asJSON {
			return writeJSON(out, map[string]any{"matches": matches, "subgraph": hops})
		}
		printHops(hops, out)
		return nil
	}
	if asJSON {
		return writeJSON(out, matches)
	}
	if len(matches) == 0 {
		fmt.Fprintln(out, "(no matches)")
		return nil
	}
	for _, m := range matches {
		fmt.Fprintf(out, "[score:%d] %s | %s\n  kw: %s\n  %s\n",
			m.Score, m.Node.ID, m.Node.Title, strings.Join(m.Node.Keywords, ", "), firstLine(m.Node.Body))
	}
	return nil
}

func cmdTraverse(g *Graph, args []string, asJSON bool, out io.Writer) error {
	depth, terms, err := parseDepthAndTerms(args, 2)
	if err != nil {
		return err
	}
	if len(terms) == 0 {
		return errors.New("usage: traverse <id|keyword...> [-depth N]")
	}
	var seeds []string
	if len(terms) == 1 {
		if _, ok := g.Nodes[terms[0]]; ok {
			seeds = []string{terms[0]}
		}
	}
	if len(seeds) == 0 {
		for _, m := range searchNodes(g, terms) {
			seeds = append(seeds, m.Node.ID)
		}
	}
	if len(seeds) == 0 {
		if asJSON {
			return writeJSON(out, []Hop{})
		}
		fmt.Fprintln(out, "(no matches)")
		return nil
	}
	hops := bfs(g, seeds, depth)
	if asJSON {
		return writeJSON(out, hops)
	}
	printHops(hops, out)
	return nil
}

func searchNodes(g *Graph, terms []string) []Match {
	norm := make([]string, 0, len(terms))
	for _, t := range terms {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" {
			norm = append(norm, t)
		}
	}
	var out []Match
	for _, n := range g.Nodes {
		score := 0
		idLow := strings.ToLower(n.ID)
		titleLow := strings.ToLower(n.Title)
		bodyLow := strings.ToLower(n.Body)
		for _, t := range norm {
			matchedKW := false
			for _, k := range n.Keywords {
				if k == t {
					score += 5
					matchedKW = true
				} else if strings.Contains(k, t) {
					score += 3
					matchedKW = true
				}
			}
			if !matchedKW && strings.Contains(idLow, t) {
				score += 2
			}
			if strings.Contains(titleLow, t) {
				score += 2
			}
			if strings.Contains(bodyLow, t) {
				score++
			}
		}
		if score > 0 {
			out = append(out, Match{Node: n, Score: score})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Node.ID < out[j].Node.ID
	})
	return out
}

func bfs(g *Graph, seeds []string, maxDepth int) []Hop {
	type qitem struct {
		id    string
		depth int
		via   string
	}
	seen := map[string]bool{}
	q := make([]qitem, 0, len(seeds))
	for _, id := range seeds {
		if _, ok := g.Nodes[id]; ok && !seen[id] {
			seen[id] = true
			q = append(q, qitem{id: id, depth: 0})
		}
	}
	var hops []Hop
	for len(q) > 0 {
		cur := q[0]
		q = q[1:]
		hops = append(hops, Hop{Depth: cur.depth, Via: cur.via, Node: g.Nodes[cur.id]})
		if cur.depth >= maxDepth {
			continue
		}
		for _, e := range g.Edges {
			if e.From == cur.id && !seen[e.To] {
				seen[e.To] = true
				q = append(q, qitem{id: e.To, depth: cur.depth + 1, via: fmt.Sprintf("%s -> %s -> %s", e.From, e.Rel, e.To)})
			} else if e.To == cur.id && !seen[e.From] {
				seen[e.From] = true
				q = append(q, qitem{id: e.From, depth: cur.depth + 1, via: fmt.Sprintf("%s <- %s <- %s", e.To, e.Rel, e.From)})
			}
		}
	}
	return hops
}

func printHops(hops []Hop, out io.Writer) {
	for _, h := range hops {
		prefix := strings.Repeat("  ", h.Depth)
		if h.Via != "" {
			fmt.Fprintf(out, "%s[d%d] (%s) %s | %s\n", prefix, h.Depth, h.Via, h.Node.ID, h.Node.Title)
		} else {
			fmt.Fprintf(out, "[d%d] %s | %s\n", h.Depth, h.Node.ID, h.Node.Title)
		}
		fmt.Fprintf(out, "%s  kw: %s\n", prefix, strings.Join(h.Node.Keywords, ", "))
		fmt.Fprintf(out, "%s  %s\n", prefix, firstLine(h.Node.Body))
	}
}

func parseDepthAndTerms(args []string, def int) (int, []string, error) {
	depth := def
	var terms []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-depth" || a == "--depth" {
			if i+1 >= len(args) {
				return 0, nil, errors.New("-depth requires an integer")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return 0, nil, fmt.Errorf("invalid -depth %q", args[i+1])
			}
			depth = n
			i++
		} else if strings.HasPrefix(a, "-depth=") || strings.HasPrefix(a, "--depth=") {
			val := strings.SplitN(a, "=", 2)[1]
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return 0, nil, fmt.Errorf("invalid -depth %q", val)
			}
			depth = n
		} else {
			terms = append(terms, a)
		}
	}
	return depth, terms, nil
}

func addEdge(g *Graph, e Edge) bool {
	for _, ex := range g.Edges {
		if ex == e {
			return false
		}
	}
	g.Edges = append(g.Edges, e)
	return true
}

func splitCSV(s string, lower bool) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if lower {
			p = strings.ToLower(p)
		}
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func mergeUnique(base, add []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(slices.Clone(base), add...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func removeItems(base, rm []string) []string {
	drop := map[string]bool{}
	for _, s := range rm {
		drop[s] = true
	}
	var out []string
	for _, s := range base {
		if !drop[s] {
			out = append(out, s)
		}
	}
	return out
}

func sortedIDs(m map[string]*Node) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
