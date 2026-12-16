package volume

import (
	"io"
	"strconv"
	"strings"

	"github.com/Get-Sybers/gomount/ntfsfs"
	"github.com/Get-Sybers/gomount/ntfsvol"
	ntfs "www.velocidex.com/golang/go-ntfs/parser"
)

const (
	// ownRecords is how many records of the master file table NTFS keeps for
	// itself: $MFT, $LogFile, $Extend and the rest are no files of the host.
	ownRecords = 16
	// rootRecord is the record of the root folder.
	rootRecord = 5
	// folderName is the flag of a file name in an index whose record is a folder.
	folderName = 0x10000000
	// shortName is the kind of a file name that is the 8.3 name alone.
	shortName = "DOS"
	// The pages the index of a folder is read through, and how many are kept.
	indexPage, indexPages = 0x1000, 1024
)

// windows reads NTFS, which gomount keeps beside fsx.FS.
type windows struct {
	fs *ntfsfs.FS
	// index reads what a folder names. ntfsfs lists a name only where the
	// record it names can be read, and says nothing of the others.
	index *ntfs.NTFSContext
}

// openNTFS opens an NTFS volume twice over one reader: to read its files,
// and to read what its folders name.
func openNTFS(ra io.ReaderAt, size int64) (backend, func(), error) {
	geometry, err := ntfsvol.ReadNTFSGeometry(ra, 0, size)
	if err != nil {
		return nil, nil, err
	}
	bounded := ntfsvol.VolumeReader(ra, 0, geometry)
	fs, err := ntfsfs.Open(bounded, 0)
	if err != nil {
		return nil, nil, err
	}
	paged, err := ntfs.NewPagedReader(bounded, indexPage, indexPages)
	if err != nil {
		fs.Close()
		return nil, nil, err
	}
	index, err := ntfs.GetNTFSContext(paged, 0)
	if err != nil {
		fs.Close()
		return nil, nil, err
	}
	return windows{fs: fs, index: index}, func() { index.Close(); fs.Close() }, nil
}

func (w windows) kind() string { return typeNTFS }

func (w windows) list(dir string) ([]Entry, error) {
	found, err := w.fs.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, len(found))
	for i, e := range found {
		out[i] = windowsEntry(e)
	}
	return append(out, w.lost(dir)...), nil
}

// lost lists what a folder names whose record cannot be read, each once and
// by its long name. Those are the names ntfsfs leaves out of a listing.
func (w windows) lost(dir string) []Entry {
	folder, err := w.index.GetMFT(rootRecord)
	if clean := strings.Trim(strings.ReplaceAll(dir, `\`, "/"), "/"); err == nil && clean != "" && clean != "." {
		folder, err = folder.Open(w.index, clean)
	}
	if err != nil {
		return nil
	}
	var out []Entry
	at := map[int64]int{}
	for _, named := range folder.Dir(w.index) {
		id := int64(named.MftReference()) //nolint:gosec // G115: a reference is 48 bits of the entry.
		if id < ownRecords || id == int64(folder.Record_number()) {
			continue
		}
		if _, err := w.index.GetMFT(id); err == nil {
			continue
		}
		name := named.File()
		isFolder := ntfs.ParseUint32(name.Reader, name.Profile.Off_FILE_NAME_Flags+name.Offset)&folderName != 0
		entry := Entry{Name: name.Name(), Dir: isFolder, Regular: !isFolder, Record: strconv.FormatInt(id, 10), Lost: true}
		i, seen := at[id]
		switch {
		case !seen:
			at[id] = len(out)
			out = append(out, entry)
		case name.NameType().Name != shortName:
			out[i] = entry
		}
	}
	return out
}

func (w windows) stat(path string) (Entry, error) {
	e, err := w.fs.Stat(path)
	return windowsEntry(e), err
}

func (w windows) open(path string) (io.ReadCloser, error) { return w.fs.Open(path) }

// windowsEntry takes the times of $STANDARD_INFORMATION. A record that is
// not allocated is a deleted file, whose clusters may hold something else.
func windowsEntry(e ntfsfs.Entry) Entry {
	listed := !e.Deleted && e.MFTID >= ownRecords
	return Entry{
		Name: e.Name, Dir: e.IsDir && listed, Regular: !e.IsDir && listed, Size: e.Size,
		Record:  strconv.FormatInt(e.MFTID, 10),
		Created: e.Btime.UTC(), Modified: e.Mtime.UTC(), Changed: e.Ctime.UTC(), Accessed: e.Atime.UTC(),
	}
}
