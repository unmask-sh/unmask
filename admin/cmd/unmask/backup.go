package main

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// cmdBackup: `unmask backup` -- one archive of what an install cannot get
// back any other way: config.yml, the uploaded logos and, on SQLite, the
// database.
//
// The database copy is taken with VACUUM INTO: one read transaction writes
// a consistent snapshot while the daemon keeps running, the pages still in
// the write-ahead log included -- which a copy of unmask.sqlite made by hand
// lacks, so it opens with its last minutes missing or not at all.  The
// logos uploaded on the Page design tab (settings.DefaultBrandingLogoDir,
// named by the config's logo_path entries) go in under branding/, the
// certificates pasted on the Gateway tab, with their keys, under nginx/, and
// a key that config.yml leaves to a file beside the database (backupKeyFiles)
// under that file's name.  Nothing else under /var/lib/unmask needs keeping:
// the nginx snippets and a self-signed certificate come back from `unmask
// render-nginx`, the GeoIP and IP range files from their update commands.  A
// MariaDB install backs its database up with mysqldump, and the archive then
// holds the rest alone.
//
// Taken before a package upgrade, the archive is what a downgrade restores.
// The schema only moves forward (internal/db/migrator.go), so the older
// version needs the database from before the upgrade, not the upgraded one.
func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	configPath := fs.String("config", "", "path to config.yml")
	out := fs.String("out", "", "directory the archive is written to (default: the database's directory on SQLite, else the current one)")
	skipSpace := fs.Bool("skip-space-check", false, "run even when the free space there looks short of what the copy of the database needs")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), backupUsage)
		fs.PrintDefaults()
	}
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	say := func(f string, a ...any) { fmt.Printf("backup: "+f+"\n", a...) }
	// Ctrl-C or a stop cancels the run, which then takes its partial files
	// away (runBackup's work directory); a second signal ends it at once.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); stop() }()
	path, err := runBackup(ctx, *configPath, *out, *skipSpace, time.Now(), say)
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	say("wrote %s", path)
	return nil
}

const backupUsage = `usage: unmask backup [-config PATH] [-out DIR] [-skip-space-check]

Writes DIR/unmask-backup-<yyyymmdd-hhmmss, UTC>.tar.gz holding config.yml,
the logos uploaded on the Page design tab (branding/, from
/var/lib/unmask/branding), the certificates and keys pasted under
Settings -> Gateway (nginx/, from nginx.output_dir), the keys config.yml leaves
to a file of their own (bv_secret, admin_secret) and, on SQLite, a consistent
copy of the database, taken with VACUUM INTO while the daemon keeps running
(what is still in the write-ahead log is in the copy).  On MariaDB the archive
holds the rest alone: back the database up with mysqldump.

A certificate nginx reads from a place of your own is yours to keep.  One that
was pasted and whose file is missing is said, and the archive is made without it.

Started as root, it works as the daemon's user (unmask), so DIR has to be one
that user can write to.  Give it one of its own, never root's home or one that
others use:  install -d -m 0700 -o unmask /var/backups/unmask

Take one before a package upgrade -- the schema only moves forward, so going back to the
older version needs the database from before it.

Restore:
  1. stop the daemon           systemctl stop unmask   (rc-service unmask stop)
  2. unpack the archive        mkdir /tmp/unmask-restore
                               tar -xzf unmask-backup-....tar.gz -C /tmp/unmask-restore
  3. put the files back        config.yml to /etc/unmask/config.yml; the database
                               file to db.sqlite_path from that config, after
                               removing the -wal and -shm files next to it;
                               the branding/ files to /var/lib/unmask/branding/;
                               the nginx/ files, certificates and keys pasted for
                               the gateway, to nginx.output_dir from that config
                               (/etc/unmask/ in the gateway container), before
                               nginx starts on it (a .key has mode 0600);
                               bv_secret, admin_secret and config_secrets, where
                               the archive has them, to /var/lib/unmask/ (mode
                               0600);
                               chown all of them to the daemon's user (unmask)
  4. start the daemon          systemctl start unmask  (rc-service unmask start)
To return to an older version, install that version between steps 3 and 4.

`

// runBackup writes the archive and returns its path.  now names the file;
// say reports what went in, and what did not.
func runBackup(ctx context.Context, configPath, outDir string, skipSpace bool, now time.Time, say func(string, ...any)) (string, error) {
	s, err := loadSettings(configPath)
	if err != nil {
		return "", err
	}
	resolved := settings.ResolvePath(configPath)
	if resolved == "" {
		return "", errors.New("no config.yml found (pass -config PATH)")
	}
	sqlite := s.DB.Driver == "" || s.DB.Driver == string(db.DriverSQLite)
	if outDir == "" {
		// The database's directory is the one place known to have room for
		// a copy of the database (see db.OpenMaintenance), and the daemon's
		// user -- which this command runs as -- can write there.
		if sqlite && s.DB.SQLitePath != "" {
			outDir = filepath.Dir(s.DB.SQLitePath)
		} else {
			outDir = "."
		}
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", notWritable(err)
	}
	stamp := now.UTC().Format("20060102-150405")
	path := filepath.Join(outDir, "unmask-backup-"+stamp+".tar.gz")

	// The work -- the archive under a temporary name, the database's
	// snapshot -- happens in a directory only this user can enter (0700),
	// next to the archive so the rename below stays on one file system.
	// The snapshot used to go beside the archive at the umask's 0644: a
	// copy of the database, every secret and address in it, readable by
	// every local user, and left behind when the run stopped halfway (the
	// database itself is 0640).  The directory goes when the run ends,
	// complete or not.
	work, err := os.MkdirTemp(outDir, ".unmask-backup-"+stamp+"-")
	if err != nil {
		return "", notWritable(err)
	}
	defer os.RemoveAll(work)
	// Written under a temporary name and renamed when complete, so a run
	// that stops halfway leaves no archive that looks whole.
	tmp := filepath.Join(work, "archive.tar.gz")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	n, err := addFileToTar(tw, resolved, "config.yml", now)
	if err != nil {
		return "", fmt.Errorf("config.yml: %w", err)
	}
	say("config.yml  %s  (%s)", humanBytesCLI(n), resolved)

	logos := brandingLogoFiles(s)
	if len(logos) == 0 {
		say("branding: no uploaded logo; nothing to copy")
	}
	for _, p := range logos {
		name := "branding/" + filepath.Base(p)
		n, err := addFileToTar(tw, p, name, now)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		say("%s  %s  (%s)", name, humanBytesCLI(n), p)
	}

	for _, c := range pastedCertFiles(s) {
		name := "nginx/" + filepath.Base(c.path)
		n, err := addOwnedFileToTar(tw, c.path, name, now)
		switch {
		case errors.Is(err, iofs.ErrNotExist):
			// nginx does not start on such a configuration, here or restored:
			// a reason to say so, not to have no backup.
			say("WARNING: %s is missing, and config.yml has it as the pasted certificate of %s: not in the archive.  Paste it again under Settings -> Gateway", c.path, c.of)
		case errors.Is(err, iofs.ErrPermission):
			say("WARNING: %s: %v; not in the archive", name, err)
		case err != nil:
			return "", fmt.Errorf("%s: %w", name, err)
		default:
			say("%s  %s  (%s)", name, humanBytesCLI(n), c.path)
		}
	}

	// This host's own copy of its passwords and keys, while config.yml has
	// the masks of an exported settings file in their place: they are nowhere
	// else then.
	if masked := settings.MaskedSecrets(resolved); len(maskedBack(masked, s.MaskedLeft())) > 0 {
		p := settings.KeptSecretsPath(resolved)
		name := filepath.Base(p)
		n, err := addFileToTar(tw, p, name, now)
		switch {
		case errors.Is(err, iofs.ErrNotExist):
			// only keys that are made where they are missing
		case err != nil:
			return "", fmt.Errorf("%s: %w", name, err)
		default:
			say("%s  %s  (%s: config.yml has ***REDACTED*** in place of what is in it)", name, humanBytesCLI(n), p)
		}
	}

	for i, key := range [2]string{s.Secret.BVSecret, s.Secret.AdminSecret} {
		p := backupKeyFiles[i]
		raw, err := os.ReadFile(p)
		if errors.Is(err, iofs.ErrNotExist) {
			continue
		}
		name := filepath.Base(p)
		if err != nil {
			say("%s: %v; not in the archive", name, err)
			continue
		}
		if key == "" || strings.TrimSpace(string(raw)) != key {
			continue // left from before config.yml had a key of its own
		}
		n, err := addFileToTar(tw, p, name, now)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		say("%s  %s  (%s)", name, humanBytesCLI(n), p)
	}

	switch {
	case !sqlite:
		say("database: %s is not in the archive; back it up with mysqldump", s.DB.Driver)
	case noSQLiteFile(s.DB):
		say("database: %s does not exist yet; nothing to copy", s.DB.SQLitePath)
	default:
		// The snapshot goes into the work directory, not next to the
		// database: SQLite refuses to write INTO an existing file, and a
		// leftover from an earlier run would otherwise make every later
		// run fail.
		snap := filepath.Join(work, "snapshot.sqlite")
		if err := sqliteSnapshot(ctx, s.DB, snap, skipSpace); err != nil {
			return "", fmt.Errorf("database snapshot: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		name := filepath.Base(s.DB.SQLitePath)
		n, err := addFileToTar(tw, snap, name, now)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		say("%s  %s  (VACUUM INTO snapshot of %s)", name, humanBytesCLI(n), s.DB.SQLitePath)
	}

	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, nil
}

// backupDirFree is db.DirFree; a var for the test.
var backupDirFree = db.DirFree

// backupDiskNeed: what a backup writes while it runs -- the copy of the
// database, and beside it the archive, for which half the copy is allowed
// (gzip brings a database of requests to about a third).
func backupDiskNeed(live int64) int64 { return live + live/2 }

// notWritable says, of a directory the archive cannot go to, whose right to
// write there is missing: root started this, and is not who it runs as.  The
// command it gives makes a new directory: install -d takes one that is there
// as well, and handing root's home to the daemon's user would lock out whoever
// logs in with a key (sshd refuses one in a home that is not its owner's).
func notWritable(err error) error {
	if !errors.Is(err, iofs.ErrPermission) {
		return err
	}
	who := runsAs()
	return fmt.Errorf("%w -- this command works as %s, the daemon's user, who may not write there: make a directory for the backups (`sudo install -d -m 0700 -o %s %s`) and name it with `-out %s`",
		err, who, who, backupOwnDir, backupOwnDir)
}

// backupOwnDir: a directory for the backups alone, as the messages name it.
const backupOwnDir = "/var/backups/unmask"

// backupKeyFiles: where the two keys are that config.yml may leave out.  A
// restored install without them makes up new ones: every visitor proves
// themselves again, and every operator signs in again.  A var for the test.
var backupKeyFiles = [2]string{settings.BVSecretSidecarPath(), settings.AdminSecretSidecarPath()}

// pastedCertFile is one file of a certificate pasted on the Gateway tab, and
// what that is for: its domains, or its place in the list.
type pastedCertFile struct{ path, of string }

// pastedCertFiles: both files of every pasted certificate config.yml has, in
// the order of the list.  The daemon keeps them beside the rendered includes.
// A self-signed one is made by the render, and those with paths of their own
// are the operator's.
func pastedCertFiles(s settings.Settings) (out []pastedCertFile) {
	dir := nginxconf.LiveOutputDir(s)
	for i, c := range s.Gateway.Certificates {
		if c.ModeResolved() != settings.GatewayTLSUpload || settings.CheckCertificateID(c.ID) != nil {
			continue
		}
		of := cmp.Or(c.Domains, fmt.Sprintf("entry %d", i+1))
		out = append(out, pastedCertFile{c.CertPathResolved(dir), of}, pastedCertFile{c.KeyPathResolved(dir), of})
	}
	return out
}

// backupBrandingDir: where the uploaded logos are; a var for the test.
var backupBrandingDir = settings.DefaultBrandingLogoDir

// brandingLogoFiles: the logo files to archive -- every regular file in the
// branding directory, and any logo_path in the config that lives elsewhere
// (a logo from before the directory existed), each once, in a fixed order.
// A path that does not exist is skipped: a logo_path left behind by a
// removed file is not a reason to fail the backup.
func brandingLogoFiles(s settings.Settings) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	if ents, err := os.ReadDir(backupBrandingDir); err == nil {
		for _, e := range ents {
			add(filepath.Join(backupBrandingDir, e.Name()))
		}
	}
	add(s.Branding.Default.LogoPath)
	sites := make([]string, 0, len(s.Branding.Sites))
	for site := range s.Branding.Sites {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	for _, site := range sites {
		add(s.Branding.Sites[site].LogoPath)
	}
	return out
}

// sqliteSnapshot writes a consistent copy of the database to dst with
// VACUUM INTO: one read transaction, the committed pages of the write-ahead
// log included, the daemon's own writes undisturbed.  dst must not exist.
//
// Refused, unless skipSpace, where dst's file system has no room for the copy
// and the archive that is then made of it: run into the end of the disk, the
// copy fails, and so does whatever else writes there meanwhile -- the daemon,
// nginx's logs.
func sqliteSnapshot(ctx context.Context, cfg settings.DB, dst string, skipSpace bool) error {
	// A maintenance connection: a single one, with SQLite's temporary
	// storage on disk, as VACUUM's is the size of the database.
	conn, err := db.OpenMaintenance(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if !skipSpace {
		sp, err := conn.Space(ctx)
		if err != nil {
			return err
		}
		need, dir := backupDiskNeed(sp.LiveBytes), filepath.Dir(filepath.Dir(dst))
		if free, err := backupDirFree(dir); err == nil && spaceShort(need, free) {
			return fmt.Errorf("the copy (%s) and the archive made of it need about %s free in %s, and %s is available: name a directory with more room with -out, or pass -skip-space-check to go ahead anyway",
				humanBytesCLI(sp.LiveBytes), humanBytesCLI(spaceWithMargin(need)), dir, humanBytesCLI(free))
		}
	}
	// The target is an expression, so it binds like any value.
	_, err = conn.ExecContext(ctx, "VACUUM INTO ?", dst)
	return err
}

// addFileToTar copies the file at src into tw as a regular entry called
// name, owner-only (the config holds the secrets, the database the
// visitors), and returns its size.
func addFileToTar(tw *tar.Writer, src, name string, modTime time.Time) (int64, error) {
	return addToTar(tw, src, &tar.Header{Name: name, Mode: 0o600, ModTime: modTime})
}

// addOwnedFileToTar is addFileToTar with the file's own mode, owner and group.
func addOwnedFileToTar(tw *tar.Writer, src, name string, modTime time.Time) (int64, error) {
	st, err := os.Stat(src)
	if err != nil {
		return 0, err
	}
	hdr, err := tar.FileInfoHeader(st, "") // the owner's and the group's names with their numbers
	if err != nil {
		return 0, err
	}
	return addToTar(tw, src, &tar.Header{Name: name, Mode: int64(st.Mode().Perm()), ModTime: modTime,
		Uid: hdr.Uid, Gid: hdr.Gid, Uname: hdr.Uname, Gname: hdr.Gname})
}

func addToTar(tw *tar.Writer, src string, hdr *tar.Header) (int64, error) {
	f, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	hdr.Typeflag, hdr.Size = tar.TypeReg, st.Size()
	if err := tw.WriteHeader(hdr); err != nil {
		return 0, err
	}
	// Exactly the size in the header: the archive is corrupt otherwise, and
	// a file that grew meanwhile (the config saved from the UI is written
	// whole and renamed, so it cannot) would be caught here, not on restore.
	if _, err := io.CopyN(tw, f, st.Size()); err != nil {
		return 0, err
	}
	return st.Size(), nil
}
