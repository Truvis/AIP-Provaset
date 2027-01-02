// Command fingerprints makes, checks and packs the rules that say what a
// device is (docs/PLATFORMS.md stage 5).
//
//	go run ./internal/tools/fingerprints record -address 172.30.0.5 -ask listen:22 -name openssh-debian-12.5 ...
//	go run ./internal/tools/fingerprints check
//	go run ./internal/tools/fingerprints pack -index dist/content -out dist/content -key-file .dev-keys/dev-1.private.json
//	go run ./internal/tools/fingerprints read -release dist/content -trust dist/content/keys
//
// record puts the questions of the scanner to one address, once each, and
// keeps the answers byte by byte. It is for programs that we have started
// ourselves in a closed network. check tries every rule on every recording.
// pack writes the file of a release with its signature. read takes it as a console does.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/outside/greet"
	"provaset/internal/outside/recognise"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fingerprints:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	commands := map[string]func(context.Context, *flag.FlagSet, []string, io.Writer) error{"record": record, "check": check, "pack": pack, "read": read}
	if len(args) == 0 || commands[args[0]] == nil {
		return errors.New("say record, check, pack or read")
	}
	return commands[args[0]](ctx, flag.NewFlagSet(args[0], flag.ContinueOnError), args[1:], out)
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func record(ctx context.Context, f *flag.FlagSet, args []string, out io.Writer) error {
	var asks list
	f.Var(&asks, "ask", "question:port, for example listen:22 or web-tls:443. Repeat it")
	address := f.String("address", "", "address of the device in the lab")
	dir := f.String("out", "lab/recordings", "directory to write to")
	rec := recognise.Recording{SchemaVersion: recognise.SchemaVersion, Date: time.Now().UTC().Format(time.DateOnly)}
	f.StringVar(&rec.Name, "name", "", "name of the recording")
	f.StringVar(&rec.By, "by", "lab", "who runs it")
	f.StringVar(&rec.Source.Image, "image", "", "image with its digest, or where the software came from")
	f.StringVar(&rec.Source.Package, "package", "", "what the package manager says")
	f.StringVar(&rec.Source.Setting, "setting", "as shipped", "what was changed")
	truth := f.String("truth", "", "JSON of the truth, see recognise.Truth")
	if err := f.Parse(args); err != nil {
		return err
	}
	to, err := netip.ParseAddr(*address)
	if err != nil {
		return err
	}
	if !to.IsPrivate() && !to.IsLoopback() {
		return fmt.Errorf("%s is not in a private network. Record only what you have started yourself", to)
	}
	if err := json.Unmarshal([]byte(*truth), &rec.Truth); err != nil {
		return fmt.Errorf("truth: %w", err)
	}
	for i, ask := range asks {
		q, p, _ := strings.Cut(ask, ":")
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || !slices.Contains(greet.Questions(), greet.Question(q)) {
			return fmt.Errorf("%s is no question with a port", ask)
		}
		if i > 0 {
			time.Sleep(time.Second)
		}
		at := netip.AddrPortFrom(to, uint16(port))
		conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", at.String())
		if err != nil {
			return err
		}
		heard, err := greet.Ask(ctx, greet.Question(q), conn, at)
		greet.Leave(conn)
		if err != nil {
			return fmt.Errorf("%s: %w", ask, err)
		}
		rec.Exchanges = append(rec.Exchanges, recognise.Exchange{Question: greet.Question(q), Port: int(port), Bytes: recognise.Forget(heard.Raw.Bytes), Certificate: heard.Raw.Certificate, TLSVersion: heard.Raw.TLSVersion})
		for _, a := range heard.Answers {
			fmt.Fprintf(out, "%s %s %v\n", rec.Name, a.Service, a.Fields)
		}
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if _, err := recognise.ParseRecording(data); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*dir, rec.Name+".json"), append(data, '\n'), 0o644)
}

func check(_ context.Context, f *flag.FlagSet, args []string, out io.Writer) error {
	rules := f.String("content", "content", "directory with fingerprints/")
	recordings := f.String("recordings", "lab/recordings", "directory with the recordings")
	if err := f.Parse(args); err != nil {
		return err
	}
	products, err := recognise.ReadProducts(filepath.Join(*rules, "fingerprints"))
	if err != nil {
		return err
	}
	list, err := recognise.ReadRecordings(*recordings)
	if err != nil {
		return err
	}
	score, faults := recognise.Prove(products, list)
	fmt.Fprintf(out, "%d products, %d recordings. Right system: %d, with version: %d. Right program: %d, with version: %d. Wrong: %d\n",
		len(products), score.Recordings, score.Device, score.DeviceVersion, score.Program, score.ProgramVersion, len(faults))
	if len(score.Unknown) > 0 {
		fmt.Fprintf(out, "Not known: %s\n", strings.Join(score.Unknown, ", "))
	}
	for _, x := range faults {
		fmt.Fprintln(out, x)
	}
	if len(faults) > 0 {
		return fmt.Errorf("%d faults", len(faults))
	}
	return nil
}

func pack(_ context.Context, f *flag.FlagSet, args []string, out io.Writer) error {
	from := f.String("content", "content", "directory with fingerprints/")
	index := f.String("index", "", "directory of the release, with index.json")
	dir := f.String("out", "", "directory to write to")
	keyFile := f.String("key-file", "", "private key (model.PrivateKey JSON)")
	unreviewed := f.Bool("allow-unreviewed", false, "also take rules that no person has read. For development only")
	if err := f.Parse(args); err != nil {
		return err
	}
	products, err := recognise.ReadProducts(filepath.Join(*from, "fingerprints"))
	if err != nil {
		return err
	}
	for _, p := range products {
		if p.Review.State != "approved" && !*unreviewed {
			return fmt.Errorf("no person has read the rules of %s", p.ID)
		}
	}
	indexBytes, err := os.ReadFile(filepath.Join(*index, "index.json"))
	if err != nil {
		return err
	}
	digest := sha256.Sum256(indexBytes)
	data, err := json.Marshal(recognise.Set{SchemaVersion: recognise.SchemaVersion, Holds: recognise.Holds, IndexSHA256: hex.EncodeToString(digest[:]), Products: products})
	if err != nil {
		return err
	}
	if _, err := recognise.ParseSet(data); err != nil {
		return err
	}
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	var key model.PrivateKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return errors.New("the key file is no private key") // never quote it
	}
	signature, err := content.SignIndex(data, key)
	if err != nil {
		return err
	}
	sig, err := json.Marshal(signature)
	if err != nil {
		return err
	}
	if err := errors.Join(os.WriteFile(filepath.Join(*dir, content.FingerprintsFile), data, 0o644), os.WriteFile(filepath.Join(*dir, content.FingerprintsSignatureFile), append(sig, '\n'), 0o644)); err != nil {
		return err
	}
	fmt.Fprintf(out, "%d products in %s, signed with %s\n", len(products), filepath.Join(*dir, content.FingerprintsFile), key.KeyID)
	return nil
}

// read takes the rules of a release in the way of a console, with every check.
func read(ctx context.Context, f *flag.FlagSet, args []string, out io.Writer) error {
	release := f.String("release", "", "directory of the release, with index.json and the rules")
	trust := f.String("trust", "", "directory with the public keys")
	if err := f.Parse(args); err != nil {
		return err
	}
	index, err := os.ReadFile(filepath.Join(*release, "index.json"))
	if err != nil {
		return err
	}
	state, err := os.MkdirTemp("", "fingerprints-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(state)
	digest := sha256.Sum256(index)
	set, err := content.PullFingerprints(ctx, content.PullOptions{Source: *release, TrustDir: *trust, StateDir: state}, &content.Set{IndexSHA256: hex.EncodeToString(digest[:])})
	if err != nil {
		return err
	}
	rules := 0
	for _, p := range set.Products {
		rules += len(p.Rules)
	}
	fmt.Fprintf(out, "%d products with %d rules, signed for this index\n", len(set.Products), rules)
	return nil
}
