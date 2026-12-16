package volume

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Get-Sybers/gomount/fsx"
	"github.com/Get-Sybers/gomount/fsx/apfs"

	// The other file systems register themselves with fsx when they are loaded.
	_ "github.com/Get-Sybers/gomount/fsx/ext4"
	_ "github.com/Get-Sybers/gomount/fsx/hfsplus"
	_ "github.com/Get-Sybers/gomount/fsx/vfat"
	_ "github.com/Get-Sybers/gomount/fsx/xfs"
	"github.com/Get-Sybers/gomount/lvm"
	"github.com/Get-Sybers/gomount/ntfsfs"
	"github.com/Get-Sybers/gomount/ntfsvol"
	"github.com/Get-Sybers/gomount/partition"
	"github.com/Get-Sybers/gomount/uac"
)

// What a place in the stack holds when it is no file system of its own.
const (
	typeNTFS      = "ntfs"
	typeAPFS      = "apfs"
	typePV        = "lvm2-pv"
	typeContainer = "apfs-container"
)

// ref is one place in the stack of an image, before it is opened.
type ref struct {
	name   string
	fstype string
	note   string
	size   int64
	ra     io.ReaderAt
	// failed is why the place cannot be read, though it is known what it holds.
	failed error
	// apfs is the 1-based index of a volume in its container.
	apfs int
	// collection is the archive a volume of a collection is read from, and
	// meta says it is the output of the collector and not the files of the host.
	collection *uac.Archive
	meta       bool
}

// resolve lists the places of an image in the order gomount numbers them:
// the partitions, or the one file system of a disk without any, then the
// logical volumes. A collection is its two trees.
func resolve(ra io.ReaderAt, size int64) ([]ref, error) {
	if _, ok := uac.Detect(ra, size); ok {
		return resolveCollection(ra, size)
	}
	var refs []ref
	var pvs []*lvm.PV
	// A file system over the whole disk outranks what its first sector reads as a table.
	whole := io.NewSectionReader(ra, 0, size)
	wholePV := lvm.IsPV(whole, size)
	if wholePV {
		r := ref{name: "disk", fstype: typePV, size: size, ra: whole}
		pvs = probe(pvs, &r, size, 0)
		refs = append(refs, r)
	} else if t := fsx.Probe(whole, size); t != "" {
		return peel(ref{name: "disk", fstype: t, size: size, ra: whole}), nil
	}
	var parts []partition.Partition
	if !wholePV {
		var err error
		if parts, err = partition.Partitions(ra, size); err != nil {
			return nil, err
		}
	}
	for i, p := range parts {
		r := ref{name: "p" + strconv.Itoa(i+1), size: p.Size, ra: io.NewSectionReader(ra, p.Offset, p.Size)}
		switch {
		case p.Size <= 0:
		case lvm.IsPV(r.ra, p.Size):
			r.fstype = typePV
			pvs = probe(pvs, &r, p.Size, p.Offset)
		case p.LikelyNTFS:
			r.fstype = typeNTFS
		default:
			r.fstype = fsx.Probe(r.ra, p.Size)
		}
		refs = append(refs, peel(r)...)
	}
	logical, err := resolveLogical(pvs)
	if err != nil {
		return nil, err
	}
	return append(refs, logical...), nil
}

// probe reads the metadata of a physical volume; one that cannot be read is
// kept in the stack with why.
func probe(pvs []*lvm.PV, r *ref, size, offset int64) []*lvm.PV {
	pv, err := lvm.ProbePV(r.ra, size, offset)
	if err != nil {
		r.failed = fmt.Errorf("LVM2 metadata: %w", err)
		return pvs
	}
	return append(pvs, pv)
}

// peel gives the volumes of an APFS container after the container itself;
// any other place is itself alone.
func peel(r ref) []ref {
	if r.fstype != typeAPFS {
		return []ref{r}
	}
	container := r
	container.fstype = typeContainer
	c, err := apfs.OpenContainer(r.ra, r.size)
	if err != nil {
		container.failed = err
		return []ref{container}
	}
	out := []ref{container}
	for _, v := range c.Volumes() {
		note := v.Name + ", " + v.RoleName
		if v.Encrypted {
			note += ", FileVault"
		}
		out = append(out, ref{
			name: r.name + "/apfs" + strconv.Itoa(v.Index), fstype: typeAPFS, note: note, size: r.size, ra: r.ra, apfs: v.Index,
		})
	}
	return out
}

// resolveLogical assembles the volume groups of the physical volumes and
// lists their logical volumes as vg/lv.
func resolveLogical(pvs []*lvm.PV) ([]ref, error) {
	if len(pvs) == 0 {
		return nil, nil
	}
	groups, err := lvm.Assemble(pvs)
	if err != nil {
		return nil, fmt.Errorf("assemble LVM: %w", err)
	}
	var refs []ref
	for _, vg := range groups {
		for _, lv := range vg.LVs {
			r := ref{name: vg.Name + "/" + lv.Name, size: lv.Extents * vg.ExtentSize}
			ra, size, err := vg.Reader(lv)
			if err != nil {
				r.fstype, r.failed = typePV, err
				refs = append(refs, r)
				continue
			}
			r.ra, r.size = ra, size
			if r.fstype = fsx.Probe(ra, size); looksNTFS(ra, size) {
				r.fstype = typeNTFS
			}
			if len(vg.Short) > 0 {
				r.note = "the image holds less of " + strings.Join(vg.Short, "; ") + " than its metadata declares"
			}
			refs = append(refs, r)
		}
	}
	return refs, nil
}

// looksNTFS reads the first sector of a volume for the name NTFS gives itself.
func looksNTFS(ra io.ReaderAt, size int64) bool {
	if size < 512 {
		return false
	}
	b, err := fsx.ReadFull(ra, 0, 512)
	return err == nil && string(b[3:11]) == "NTFS    " && b[510] == 0x55 && b[511] == 0xAA
}

// resolveCollection gives the two trees of a UAC collection: the files of
// the host under [root], and what the collector wrote beside them.
func resolveCollection(ra io.ReaderAt, size int64) ([]ref, error) {
	a, err := uac.Open(ra, size)
	if err != nil {
		return nil, err
	}
	note := ""
	if a.Truncated() != nil {
		note = "the archive ends inside a member"
	}
	return []ref{
		{name: "[root]", fstype: uac.FSTypeRoot, note: note, size: size, collection: a},
		{name: "uac", fstype: uac.FSTypeMeta, note: note, size: size, collection: a, meta: true},
	}, nil
}

// guarded opens the file system of a place, and gives a fault in its reader
// as the reason the place cannot be read.
func (r ref) guarded() (fs backend, release func(), err error) {
	defer func() {
		if fault := recover(); fault != nil {
			fs, release, err = nil, nil, fmt.Errorf("malformed file system: %v", fault)
		}
	}()
	return r.open()
}

// open opens the file system of a place. The second result releases what the
// file system holds, where it holds anything.
func (r ref) open() (backend, func(), error) {
	switch r.fstype {
	case uac.FSTypeRoot, uac.FSTypeMeta:
		if r.meta {
			return posix{r.collection.Meta()}, nil, nil
		}
		return posix{r.collection.Root()}, nil, nil
	case typeAPFS:
		c, err := apfs.OpenContainer(r.ra, r.size)
		if err != nil {
			return nil, nil, err
		}
		v, err := c.OpenVolume(r.apfs)
		if err != nil {
			return nil, nil, err
		}
		return posix{v}, nil, nil
	case typeNTFS:
		geometry, err := ntfsvol.ReadNTFSGeometry(r.ra, 0, r.size)
		if err != nil {
			return nil, nil, err
		}
		fs, err := ntfsfs.Open(ntfsvol.VolumeReader(r.ra, 0, geometry), 0)
		if err != nil {
			return nil, nil, err
		}
		return windows{fs}, fs.Close, nil
	}
	fs, err := fsx.Open(r.ra, r.size)
	if err != nil {
		return nil, nil, err
	}
	return posix{fs}, nil, nil
}
