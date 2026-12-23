package command

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/get-sybers/slopmop/internal/exposure"
	"github.com/get-sybers/slopmop/internal/indicator"
	"github.com/get-sybers/slopmop/internal/store"
	"github.com/get-sybers/slopmop/internal/trace"
)

// stored is the database of a run: what each file holds is written to it as
// the file is read, and read from it where the report needs it again.
type stored struct {
	db *store.DB
	// ids gives the place of each file in the database, by its path.
	ids map[string]int64
	// dir is the output folder and name the name the database is saved
	// under; made says that the run made the folder.
	dir, name string
	made      bool
	// unmade is why the database could not be made in the output folder: the
	// run then holds it in memory, and is not saved.
	unmade error
	// kept says that the database has taken its name.
	kept bool

	mu  sync.Mutex
	err error
}

// workSuffix ends the name of the database while the run writes to it; the
// saved file is packed from it.
const workSuffix = ".run" + partSuffix

// keep makes the database of a run in a new file of the output folder, as
// every saved file is made. Where the folder takes no file, the run holds
// the database in memory: it still reports, and its save fails.
func keep(dir, name string) (*stored, error) {
	_, missing := os.Stat(dir)
	k := &stored{dir: dir, name: name, ids: map[string]int64{}}
	if k.unmade = os.MkdirAll(dir, 0o750); k.unmade == nil {
		k.made = errors.Is(missing, fs.ErrNotExist)
		k.db, k.unmade = makeStore(dir, name+workSuffix)
	}
	if k.unmade != nil {
		k.unmade = fmt.Errorf("output folder: %w", k.unmade)
		var err error
		if k.db, err = store.OpenMemory(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// makeStore makes the database in a new file of the folder.
func makeStore(dir, work string) (*store.DB, error) {
	out, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	if err = writePart(out, work, nil); err != nil {
		return nil, err
	}
	db, err := store.Open(filepath.Join(dir, work))
	if err != nil {
		return nil, errors.Join(err, out.Remove(work))
	}
	return db, nil
}

// pack writes the database into its part, in the order of its rows, so the
// saved file is the same for the same evidence; the file the run wrote to
// is then taken away. A database the folder could not hold is not saved.
func (k *stored) pack(out *os.Root) error {
	if k.unmade != nil {
		return k.unmade
	}
	if err := k.failed(); err != nil {
		return err
	}
	if err := writePart(out, k.name+partSuffix, nil); err != nil {
		return err
	}
	if err := k.db.Pack(filepath.Join(k.dir, k.name+partSuffix)); err != nil {
		return err
	}
	if err := k.close(); err != nil {
		return err
	}
	if err := out.Remove(k.name + workSuffix); err != nil {
		return fmt.Errorf("output folder: %w", err)
	}
	return nil
}

// close ends the use of the database. Calling it again does nothing.
func (k *stored) close() error {
	if k == nil || k.db == nil {
		return nil
	}
	db := k.db
	k.db = nil
	return db.Close()
}

// discard closes the database and takes away the file the run wrote to
// and, where the run was not saved, its part, and the folder with them
// where the run made the folder and nothing else is in it.
func (k *stored) discard() {
	if k == nil {
		return
	}
	// A run that failed has said so; what fails here adds nothing to it.
	_ = k.close()
	if k.kept || k.unmade != nil {
		return
	}
	_ = os.Remove(filepath.Join(k.dir, k.name+workSuffix))
	_ = os.Remove(filepath.Join(k.dir, k.name+partSuffix))
	if k.made {
		_ = os.Remove(k.dir)
	}
}

// fail notes the first failure of a read of the database; the run reports it.
func (k *stored) fail(err error) {
	if err == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err == nil {
		k.err = err
	}
}

// failed is the first failure of a read of the database, if any.
func (k *stored) failed() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.err
}

// toStore writes what one file holds as the database takes it: its indicators, each with what its
// text says of where it stands, and the values the exposure found.
func toStore(place int, r trace.Reading, text string, items []exposure.Item) store.Held {
	h := store.Held{File: int64(place) + 1}
	for n, m := range r.Step.Matches {
		span, _ := r.Step.Held(n)
		h.Indicators = append(h.Indicators, store.Indicator{
			Type: m.Type, Value: m.Value, Start: m.Start, Line: m.Line,
			Dollar: afterDollar(text, m), InPath: inPath(text, m.Start, m.Line),
			First: span.First, Last: span.Last,
		})
	}
	for _, it := range items {
		h.Exposures = append(h.Exposures, store.Exposure{
			Kind: it.Kind, Value: it.Value, Account: it.Account, Form: it.Form, Service: it.Service, Line: it.Line,
		})
	}
	return h
}

// afterDollar reports whether a match stands at its place after a '$', as
// the address in "$USER@corp.example" does: it is a variable and a domain.
func afterDollar(text string, m indicator.Match) bool {
	return m.Line > 0 && m.Start > 0 && m.Start <= len(text) && text[m.Start-1] == '$' && strings.HasPrefix(text[m.Start:], m.Value)
}

func items(found []store.Exposure) []exposure.Item {
	if len(found) == 0 {
		return nil
	}
	out := make([]exposure.Item, len(found))
	for i, e := range found {
		out[i] = exposure.Item{Kind: e.Kind, Value: e.Value, Account: e.Account, Form: e.Form, Service: e.Service, Line: e.Line}
	}
	return out
}

// items returns the values the exposure found in a file.
func (k *stored) items(path string) []exposure.Item {
	found, err := k.db.Exposures(k.ids[path])
	k.fail(err)
	return items(found)
}

// itemsOn returns the values the exposure found on some lines of a file.
func (k *stored) itemsOn(path string, from, to int) []exposure.Item {
	found, err := k.db.ExposuresOn(k.ids[path], from, to)
	k.fail(err)
	return items(found)
}

// indicators calls visit with each indicator of a file.
func (k *stored) indicators(path string, visit func(store.Indicator)) {
	k.fail(k.db.Indicators(k.ids[path], visit))
}

// values returns the indicators of one type that a file holds.
func (k *stored) values(path, typ string) []string {
	if k == nil || k.db == nil {
		return nil
	}
	found, err := k.db.Values(k.ids[path], typ)
	k.fail(err)
	return found
}

// record writes down the files as the timeline places them, and the intents
// their paths name.
func (k *stored) record(a analysis) error {
	files := make([]store.File, len(a.timeline.Steps))
	for i, s := range a.timeline.Steps {
		f := s.File
		files[i] = store.File{
			ID: k.ids[f.Path], Path: f.Path, Role: string(f.Role), SHA256: f.SHA256, Note: string(f.Note), Log: s.Log,
			Size: f.Size, Lines: f.Lines, Step: i + 1, Time: s.Time(), Intent: a.intentOf[f.Path],
		}
	}
	if err := k.db.SetFiles(files); err != nil {
		return err
	}
	intents := make([]store.Intent, len(a.intents))
	for i, r := range a.intents {
		intents[i] = store.Intent{
			ID: r.ref.ID, Task: r.ref.Task, Forms: r.forms, First: r.from, Last: r.until, Files: len(r.files), Requests: r.requests,
		}
	}
	return k.db.SetIntents(intents)
}

// counts counts the different values of each type of indicator, by type.
func (k *stored) counts() []store.Count {
	if k == nil || k.db == nil {
		return nil
	}
	found, err := k.db.Counts()
	k.fail(err)
	return found
}
