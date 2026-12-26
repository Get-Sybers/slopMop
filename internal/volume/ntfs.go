package volume

import (
	"io"
	"strconv"

	"github.com/Get-Sybers/gomount/ntfsfs"
	"github.com/Get-Sybers/gomount/ntfsvol"
)

// ownRecords is how many records of the master file table NTFS keeps for
// itself: $MFT, $LogFile, $Extend and the rest are no files of the host.
const ownRecords = 16

// windows reads NTFS, which gomount keeps beside fsx.FS.
type windows struct{ fs *ntfsfs.FS }

func openNTFS(ra io.ReaderAt, size int64) (backend, func(), error) {
	geometry, err := ntfsvol.ReadNTFSGeometry(ra, 0, size)
	if err != nil {
		return nil, nil, err
	}
	fs, err := ntfsfs.Open(ntfsvol.VolumeReader(ra, 0, geometry), 0)
	if err != nil {
		return nil, nil, err
	}
	return windows{fs: fs}, func() { fs.Close() }, nil
}

func (w windows) kind() string { return typeNTFS }

// list gives what a folder names beside the error where its index is damaged in part.
func (w windows) list(dir string) ([]Entry, error) {
	found, err := w.fs.ReadDir(dir)
	out := make([]Entry, len(found))
	for i, e := range found {
		out[i] = windowsEntry(e)
	}
	return out, err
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
		Record: strconv.FormatInt(e.MFTID, 10), Lost: e.Err != nil,
		Created: e.Btime.UTC(), Modified: e.Mtime.UTC(), Changed: e.Ctime.UTC(), Accessed: e.Atime.UTC(),
	}
}
