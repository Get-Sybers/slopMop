// Package volume reads the volumes of a disk image or of a collection through
// gomount: in this process, read-only, with nothing mounted.
package volume

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/Get-Sybers/gomount/fsx"
	"github.com/Get-Sybers/gomount/image"
	"github.com/Get-Sybers/gomount/ntfsfs"
	"github.com/Get-Sybers/gomount/uac"
)

// ErrNoVolume says a file holds nothing that reads as a volume.
var ErrNoVolume = errors.New("no partition, file system or collection is recognised in it")

// ownRecords is how many records of the master file table NTFS keeps for
// itself: $MFT, $LogFile, $Extend and the rest are no files of the host.
const ownRecords = 16

// The type bits of a POSIX mode, and the one a regular file has.
const (
	modeType    = 0o170000
	modeRegular = 0o100000
)

// Image is an opened image and the volumes it holds.
type Image struct {
	volumes []*Volume
	release []func()
	// lock lets one read of the image be made at a time: the readers of a
	// volume are not all safe for two at once, and every volume shares the image.
	lock sync.Mutex
}

// Volume is one place in the stack of an image: a partition, a logical
// volume, a volume of an APFS container, or a tree of a collection.
type Volume struct {
	// Name is the place: p1, vg/lv, p2/apfs1, disk, or [root] and uac.
	Name string
	// Type is the file system, or empty where none is recognised.
	Type string
	// Note is what the stack says of the volume beyond its type.
	Note string
	// Err is why a volume whose file system is recognised cannot be read.
	Err  error
	fs   backend
	lock *sync.Mutex
}

// Entry is a file or a folder of a volume, with the times its file system
// keeps. A time the file system does not keep is zero.
type Entry struct {
	Name string
	// Dir is a folder, and Regular a file that is neither a link nor special.
	Dir, Regular bool
	Size         int64
	// Record is the inode, or the record of the master file table.
	Record                               string
	Created, Modified, Changed, Accessed time.Time
}

// backend is what every file system of gomount is read through.
type backend interface {
	// kind names the file system where it is known more closely once it is opened.
	kind() string
	list(dir string) ([]Entry, error)
	stat(path string) (Entry, error)
	open(path string) (io.ReadCloser, error)
}

// Open opens the image at path read-only and resolves the volumes it holds.
// A volume that cannot be read is listed with why; the others are still read.
func Open(path string) (*Image, error) {
	ra, size, closeImage, err := image.OpenImage(path)
	if err != nil {
		return nil, err
	}
	img := &Image{release: []func(){func() { _ = closeImage() }}}
	refs, err := guard(func() ([]ref, error) { return resolve(ra, size) })
	if err != nil {
		img.Close()
		return nil, err
	}
	closed := map[*uac.Archive]bool{}
	for _, r := range refs {
		if r.collection != nil && !closed[r.collection] {
			closed[r.collection] = true
			img.release = append(img.release, func() { _ = r.collection.Close() })
		}
		// A container holds volumes and no files: it is listed only when it cannot be read.
		if (r.fstype == typePV || r.fstype == typeContainer) && r.failed == nil {
			continue
		}
		v := &Volume{Name: r.name, Type: r.fstype, Note: r.note, Err: r.failed, lock: &img.lock}
		if v.Type != "" && v.Err == nil {
			var release func()
			if v.fs, release, v.Err = r.guarded(); release != nil {
				img.release = append(img.release, release)
			}
		}
		// A file system that opens and cannot list its root holds nothing to read.
		if v.fs != nil && v.Err == nil {
			if kind := v.fs.kind(); kind != "" {
				v.Type = kind
			}
			_, v.Err = v.List("/")
		}
		img.volumes = append(img.volumes, v)
	}
	if len(img.volumes) == 0 {
		img.Close()
		return nil, ErrNoVolume
	}
	return img, nil
}

// Volumes lists every volume of the image, in the order of its stack.
func (i *Image) Volumes() []*Volume { return i.volumes }

// Close releases the image. Nothing was written to it.
func (i *Image) Close() {
	i.lock.Lock()
	defer i.lock.Unlock()
	for n := len(i.release) - 1; n >= 0; n-- {
		i.release[n]()
	}
	i.release = nil
}

// Readable reports whether the files of the volume can be read.
func (v *Volume) Readable() bool { return v.fs != nil && v.Err == nil }

// List gives what a folder of the volume holds. A path is slash separated
// and begins at the root of the volume.
func (v *Volume) List(dir string) ([]Entry, error) {
	v.lock.Lock()
	defer v.lock.Unlock()
	return guard(func() ([]Entry, error) { return v.fs.list(dir) })
}

// Stat gives the entry at a path of the volume.
func (v *Volume) Stat(path string) (Entry, error) {
	v.lock.Lock()
	defer v.lock.Unlock()
	return guard(func() (Entry, error) { return v.fs.stat(path) })
}

// Open opens a file of the volume to be read from its beginning.
func (v *Volume) Open(path string) (io.ReadCloser, error) {
	v.lock.Lock()
	defer v.lock.Unlock()
	r, err := guard(func() (io.ReadCloser, error) { return v.fs.open(path) })
	if err != nil {
		return nil, err
	}
	return &content{from: r, lock: v.lock}, nil
}

// guard turns a fault inside a reader of a file system into an error: an
// image is evidence, and what it holds is not to stop the run.
func guard[T any](read func() (T, error)) (out T, err error) {
	defer func() {
		if fault := recover(); fault != nil {
			err = fmt.Errorf("malformed file system: %v", fault)
		}
	}()
	return read()
}

// content reads a file of a volume, one read of the image at a time.
type content struct {
	from io.ReadCloser
	lock *sync.Mutex
}

func (c *content) Read(p []byte) (int, error) {
	c.lock.Lock()
	defer c.lock.Unlock()
	return guard(func() (int, error) { return c.from.Read(p) })
}

func (c *content) Close() error {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.from.Close()
}

// posix reads the file systems gomount keeps behind fsx.FS.
type posix struct{ fs fsx.FS }

func (p posix) kind() string { return p.fs.Info().Type }

func (p posix) list(dir string) ([]Entry, error) {
	found, err := p.fs.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, len(found))
	for i, e := range found {
		out[i] = posixEntry(e)
	}
	return out, nil
}

func (p posix) stat(path string) (Entry, error) {
	e, err := p.fs.Stat(path)
	return posixEntry(e), err
}

func (p posix) open(path string) (io.ReadCloser, error) { return p.fs.Open(path) }

func posixEntry(e fsx.Entry) Entry {
	out := Entry{
		Name: e.Name, Dir: e.IsDir && e.Allocated, Size: e.Size,
		Created: e.Btime.UTC(), Modified: e.Mtime.UTC(), Changed: e.Ctime.UTC(), Accessed: e.Atime.UTC(),
	}
	// A file system that keeps no mode leaves it zero, and its files are regular.
	kind := e.Mode & modeType
	out.Regular = !e.IsDir && e.LinkTarget == "" && e.Allocated && (kind == 0 || kind == modeRegular)
	if e.Inode != 0 {
		out.Record = strconv.FormatUint(e.Inode, 10)
	}
	return out
}

// windows reads NTFS, which gomount keeps beside fsx.FS.
type windows struct{ fs *ntfsfs.FS }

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
	return out, nil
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
