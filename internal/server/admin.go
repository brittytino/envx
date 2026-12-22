package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/brittytino/envx/internal/db"
	"github.com/brittytino/envx/internal/fsx"
	"github.com/brittytino/envx/internal/vault"
)

// Commands for whoever runs the server, used on the machine itself: envx admin …

const adminUsage = `Look after an envx server, on the machine it runs on.

  envx admin status                      version, size, last backup, master key, and what needs attention
  envx admin users [text]                everybody with an account
  envx admin test-email <address>        check the e-mail settings

Locked out
  envx admin reset-password <email>      print a new temporary password (also turns off two-factor)
  envx admin reset-2fa <email>           turn off two-factor for somebody who lost their phone
  envx admin make-admin <email>          make somebody a server administrator (and turn their account on)
  envx admin set-owner <org> <email>     make somebody an owner of an organization
             [--unlock]                  and switch off its rules about single sign-on, two-factor and addresses

Backups
  envx admin backup <file>               copy the database and check the copy ("-" writes it to standard output)
  envx admin verify <file>               check a backup, and that your master key opens it
  envx admin restore <file>              replace the database with a backup; the current one is kept beside it

Master key
  envx admin rotate-key                  change the master key and encrypt everything that depends on it again

restore and rotate-key need the server to be stopped. Everything else is safe while it runs.
The data folder comes from ENVX_DATA_DIR. In Docker: docker exec envx /envx admin status
`

// Admin runs one of the commands above.
func Admin(cfg Config, args []string) error {
	return (&operator{cfg: cfg, out: os.Stdout, err: os.Stderr}).run(args)
}

type operator struct {
	cfg      Config
	out, err io.Writer
}

// console is who the audit log names for work done here. It can't be mistaken for a person or a token.
var console = &Principal{User: &User{Email: "server console"}}

func (o *operator) printf(f string, v ...any) { fmt.Fprintf(o.out, f, v...) }

func (o *operator) run(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	flags := map[string]bool{}
	var rest []string
	for _, s := range args[min(1, len(args)):] {
		if strings.HasPrefix(s, "--") {
			flags[s] = true
		} else {
			rest = append(rest, s)
		}
	}
	type command struct {
		min, max int
		flag     string
		fn       func(a []string) error
	}
	withApp := func(fn func(a *App, args []string) error) func([]string) error {
		return func(args []string) error {
			a, err := openApp(o.cfg)
			if err != nil {
				return err
			}
			defer a.close()
			return fn(a, args)
		}
	}
	cmds := map[string]command{
		"status":         {0, 0, "", withApp(o.status)},
		"users":          {0, 1, "", withApp(o.users)},
		"test-email":     {1, 1, "", withApp(o.testEmail)},
		"reset-password": {1, 1, "", withApp(o.resetPassword)},
		"reset-2fa":      {1, 1, "", withApp(o.reset2FA)},
		"make-admin":     {1, 1, "", withApp(o.makeAdmin)},
		"set-owner":      {2, 2, "--unlock", withApp(func(a *App, args []string) error { return o.setOwner(a, args[0], args[1], flags["--unlock"]) })},
		"backup":         {1, 1, "", func(a []string) error { return o.backup(a[0]) }},
		"verify":         {1, 1, "", func(a []string) error { return o.verify(a[0]) }},
		"restore":        {1, 1, "", func(a []string) error { return o.restore(a[0]) }},
		"rotate-key":     {0, 0, "", func([]string) error { return o.rotateKey() }},
	}
	if name == "" || name == "help" || name == "-h" || name == "--help" || flags["--help"] {
		o.printf("%s", adminUsage)
		return nil
	}
	c, ok := cmds[name]
	if !ok {
		return fmt.Errorf("there is no command %q. See: envx admin help", name)
	}
	delete(flags, c.flag)
	if len(rest) < c.min || len(rest) > c.max || len(flags) > 0 {
		for _, l := range strings.Split(adminUsage, "\n") {
			if strings.HasPrefix(l, "  envx admin "+name+" ") {
				return fmt.Errorf("use it like this:\n%s", l)
			}
		}
	}
	return c.fn(rest)
}

// ---------- opening what is there ----------

func dbPath(cfg Config) string { return filepath.Join(absDir(cfg.DataDir), db.File) }

// openFound opens the database that must already exist, without upgrading it. A command that quietly started a new
// one in the wrong folder would report success about nothing.
func openFound(cfg Config) (*sql.DB, *evidence, error) {
	d, schema, err := db.Existing(dbPath(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("there is no envx database in %s. Set ENVX_DATA_DIR to the data folder of your server", absDir(cfg.DataDir))
	} else if err != nil {
		return nil, nil, err
	}
	e, err := gatherEvidence(d, schema)
	if err != nil {
		d.Close()
		return nil, nil, err
	}
	return d, e, nil
}

// openApp gives a command what the server's own code needs. It works beside a running server.
func openApp(cfg Config) (*App, error) {
	d, e, err := openFound(cfg)
	if err != nil {
		return nil, err
	}
	a, err := appOn(cfg, d, e)
	if err != nil {
		d.Close()
	}
	return a, err
}

func appOn(cfg Config, d *sql.DB, e *evidence) (*App, error) {
	if e.schema != db.Latest() {
		return nil, fmt.Errorf("this database is from an older version of envx (schema %d, this version uses %d). Start the server once: it makes a copy and upgrades it", e.schema, db.Latest())
	}
	v, err := chooseKey(cfg.DataDir, e, false)
	if err != nil {
		return nil, err
	}
	a := &App{db: d, v: v, cfg: cfg, rl: newLimiter()}
	a.ctx, a.stop = context.WithCancel(context.Background())
	if a.sealKey, err = a.serverKey("audit_seal"); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *App) close() {
	a.stop()
	a.db.Close()
}

func (o *operator) find(a *App, email string) (*account, error) {
	u, err := a.accountBy("email", strings.ToLower(strings.TrimSpace(email)))
	if err == errNotFound {
		return nil, fmt.Errorf("no account with the e-mail %s. See: envx admin users", email)
	}
	return u, err
}

// ---------- status, people ----------

func (o *operator) status(a *App, _ []string) error {
	s, err := a.status()
	if err != nil {
		return err
	}
	running := "no"
	if l, err := lockData(a.cfg.DataDir, 0); err != nil {
		running = "yes"
	} else {
		l.Close()
	}
	w := tabwriter.NewWriter(o.out, 0, 0, 2, ' ', 0)
	line := func(k, f string, v ...any) { fmt.Fprintf(w, "%s\t%s\n", k, fmt.Sprintf(f, v...)) }
	line("Version", "%s (schema %d)", s.Version, s.Schema)
	line("Running", "%s", running)
	line("Database", "%s, %s", dbPath(a.cfg), humanBytes(s.DBBytes))
	line("Free disk space", "%s", humanBytes(s.DiskFree))
	line("People", "%d", s.Users)
	line("Organizations", "%d", s.Orgs)
	line("Projects", "%d with %d variables", s.Projects, s.Variables)
	line("Address", "%s", orDefault(s.PublicURL, "not set (ENVX_PUBLIC_URL)"))
	line("Sign-up", "%s", map[string]string{"open": "open to everybody", "invite": "by invitation"}[s.Signup])
	line("E-mail", "%s", map[bool]string{true: "on", false: "off"}[s.Email])
	line("Master key", "%s, from the %s%s", s.Key.ID, s.Key.Source, map[bool]string{true: ", changed " + when(s.Key.RotatedAt)}[s.Key.RotatedAt > 0])
	if b := s.Backup; b.Dir != "" {
		line("Backups", "every %d hours to %s, %d of at most %d there, last good one %s", b.Hours, b.Dir, b.Files, b.Keep, when(b.LastGoodAt))
	} else {
		line("Backups", "off")
	}
	w.Flush()
	for i, x := range s.Warnings {
		if i == 0 {
			o.printf("\nNeeds attention\n")
		}
		o.printf("  %s\n", x.Text)
	}
	return nil
}

func (o *operator) users(a *App, args []string) error {
	us, err := a.userRows(strings.Join(args, ""))
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(o.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "E-MAIL\tSERVER ADMIN\tTWO-FACTOR\tLAST ACTIVE\tORGANIZATIONS")
	for _, u := range us {
		var orgs []string
		for _, x := range u.Orgs {
			if !x.Personal {
				orgs = append(orgs, x.Slug+" ("+x.Role+")")
			}
		}
		state := when(u.LastActive)
		if u.Disabled {
			state = "turned off"
		}
		yes := map[bool]string{true: "yes", false: "no"}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", clip(u.Email, 80), yes[u.ServerAdmin], yes[u.TwoFactor], state, orDefault(strings.Join(orgs, ", "), "-"))
	}
	w.Flush()
	if len(us) == maxUserRows {
		o.printf("Only the first %d are shown. Search with: envx admin users <text>\n", maxUserRows)
	}
	return nil
}

func (o *operator) testEmail(a *App, args []string) error {
	if !a.emailEnabled() {
		return errors.New("set ENVX_SMTP_URL, ENVX_SMTP_FROM and ENVX_PUBLIC_URL first")
	}
	if err := a.sendMail(args[0], "envx test", "E-mail from envx works.\n"); err != nil {
		return err
	}
	o.printf("Sent. Check that it arrived at %s, and not in the spam folder.\n", args[0])
	return nil
}

// ---------- locked out ----------

func (o *operator) resetPassword(a *App, args []string) error {
	u, err := o.find(a, args[0])
	if err != nil {
		return err
	}
	pw := newID()
	if err := a.setPassword(u.ID, pw); err != nil {
		return err
	}
	if err := a.clear2FA(u.ID); err != nil {
		return err
	}
	o.record(a, u, "user.password.reset", "new password and two-factor turned off, signed out everywhere")
	o.printf("Temporary password for %s: %s\nTwo-factor is off, and they were signed out everywhere. Ask them to choose a new password under Account.\n", u.Email, pw)
	if u.Disabled {
		o.printf("The account is still turned off. Turn it on in the web app.\n")
	}
	return nil
}

func (o *operator) reset2FA(a *App, args []string) error {
	u, err := o.find(a, args[0])
	if err != nil {
		return err
	}
	if !u.TwoFactor {
		return fmt.Errorf("%s doesn't use two-factor", u.Email)
	}
	if err := a.reset2FA(u.ID); err != nil {
		return err
	}
	o.record(a, u, "user.2fa.reset", "signed out everywhere")
	o.printf("Two-factor is off for %s, and they were signed out everywhere. Their password still works.\n", u.Email)
	return nil
}

// record writes to the server's log and to those of the person's organizations.
func (o *operator) record(a *App, u *account, action, detail string) {
	teams, err := a.teamsOf(u.ID)
	if err == nil {
		err = a.auditAccount(console, teams, action, u.Email, detail)
	}
	o.unlogged(err)
}

func (o *operator) unlogged(err error) {
	if err != nil {
		fmt.Fprintln(o.err, "This worked, but could not be written to the audit log:", err)
	}
}

func (o *operator) makeAdmin(a *App, args []string) error {
	u, err := o.find(a, args[0])
	if err != nil {
		return err
	}
	if u.ServerAdmin && !u.Disabled {
		o.printf("%s is a server administrator already.\n", u.Email)
		return nil
	}
	if _, err := a.db.Exec(`UPDATE users SET server_admin=1,disabled=0 WHERE id=?`, u.ID); err != nil {
		return err
	}
	o.unlogged(a.audit(console, "", "", "user.admin.add", u.Email, map[bool]string{true: "account turned on again"}[u.Disabled]))
	o.printf("%s is a server administrator now.%s\n", u.Email, map[bool]string{true: " Their account was turned off and is on again."}[u.Disabled])
	return nil
}

// setOwner is the way back into an organization that nobody can manage any more.
func (o *operator) setOwner(a *App, slug, email string, unlock bool) error {
	u, err := o.find(a, email)
	if err != nil {
		return err
	}
	org, err := scanOrg(a.db.QueryRow(`SELECT id,name,slug,personal,policy FROM orgs WHERE slug=?`, slug))
	if err == sql.ErrNoRows {
		return fmt.Errorf("there is no organization with the short name %s. See: envx admin users", slug)
	} else if err != nil {
		return err
	}
	if org.Personal {
		return fmt.Errorf("%s is somebody's own workspace. It always belongs to that person", slug)
	}
	var was string
	if err := a.db.QueryRow(`SELECT role FROM members WHERE org_id=? AND user_id=?`, org.ID, u.ID).Scan(&was); err != nil && err != sql.ErrNoRows {
		return err
	}
	if was != "owner" {
		if _, err := a.db.Exec(`INSERT INTO members(org_id,user_id,role,created_at) VALUES(?,?,'owner',?) ON CONFLICT(org_id,user_id) DO UPDATE SET role='owner'`, org.ID, u.ID, now()); err != nil {
			return err
		}
		o.unlogged(a.audit(console, org.ID, "", "member.role", u.Email, orDefault(was, "not a member")+" → owner"))
		o.printf("%s is an owner of %s now.\n", u.Email, org.Slug)
	} else {
		o.printf("%s is an owner of %s already.\n", u.Email, org.Slug)
	}
	if u.Disabled {
		o.printf("Their account is turned off. Turn it on in the web app, or with: envx admin make-admin %s\n", u.Email)
	}
	next := org.Policy
	next.SSOOnly, next.Require2FA, next.AllowedIPs = false, false, nil
	before, _ := json.Marshal(org.Policy)
	after, _ := json.Marshal(next)
	if !org.Policy.SSOOnly && !org.Policy.Require2FA && len(org.Policy.AllowedIPs) == 0 {
		return nil
	}
	if !unlock {
		o.printf("%s still has rules about how people sign in (single sign-on, two-factor or allowed addresses). If they keep you out, run this again with --unlock.\n", org.Slug)
		return nil
	}
	if _, err := a.db.Exec(`UPDATE orgs SET policy=? WHERE id=?`, string(after), org.ID); err != nil {
		return err
	}
	diff := policyDiff(before, after)
	o.unlogged(a.audit(console, org.ID, "", "policy.update", org.Slug, diff))
	o.printf("Switched off: %s\nTurn these rules on again under Rules as soon as you are back in.\n", diff)
	return nil
}

// ---------- backups ----------

const keyReminder = `The master key is NOT in this file, and without it the backup is worthless. Keep a copy of the key somewhere else.
`

func (o *operator) keyPlace(v *vault.Vault) string {
	if v.Origin.Env != "" {
		return "the value of " + v.Origin.Env
	}
	p, err := filepath.Abs(v.Origin.File)
	if err != nil {
		return v.Origin.File
	}
	return p
}

// backup works with any schema: before an upgrade is when people want one most.
func (o *operator) backup(dst string) error {
	d, e, err := openFound(o.cfg)
	if err != nil {
		return err
	}
	defer d.Close()
	v, err := chooseKey(o.cfg.DataDir, e, false)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // to clean up behind an interrupted copy
	defer stop()
	info, file := o.out, dst
	if dst == "-" { // a file is needed in between; the data folder is where there is certain to be a disk
		info = o.err
		dir, err := os.MkdirTemp(absDir(o.cfg.DataDir), ".envx-stream-")
		if err != nil {
			return err
		}
		defer os.Remove(dir)
		file = filepath.Join(dir, db.File)
		defer os.Remove(file)
	}
	var c contents
	var broken []string
	size, err := copyDatabase(ctx, d, file, func(q *sql.DB, schema int) error {
		found, err := gatherEvidence(q, schema)
		if err != nil {
			return err
		}
		if c, err = readContents(q, schema); err != nil {
			return err
		}
		broken, err = opensWith(q, v, found)
		return err
	})
	stop()
	if err != nil {
		return err
	}
	if dst == "-" {
		if err := o.stream(file, size); err != nil {
			return err
		}
		dst = "standard output"
	}
	fmt.Fprintf(info, "Database copied to %s (%s). It is intact, and the master key %s opens it.\nIt holds %s.\n%s  Yours is %s\n", dst, humanBytes(size), v.ID(), c, keyReminder, o.keyPlace(v))
	tellBroken(info, broken)
	if e.schema == db.Latest() {
		if a, err := appOn(o.cfg, d, e); err == nil {
			o.unlogged(a.audit(console, "", "", "server.backup", filepath.Base(dst), humanBytes(size)))
			a.stop()
		}
	}
	return nil
}

func (o *operator) stream(file string, size int64) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	os.Remove(file) // gone even if the reader hangs up halfway
	n, err := io.Copy(o.out, f)
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return fmt.Errorf("the copy was cut off after %d of %d bytes: %w", n, size, err)
	}
	return nil
}

func tellBroken(w io.Writer, broken []string) {
	if len(broken) > 0 {
		fmt.Fprintf(w, "Not everything in it can be decrypted: %s. The backup itself is fine; it was like that before.\n", strings.Join(broken, "; "))
	}
}

// examined is a backup that was found to be good.
type examined struct {
	db       *sql.DB
	evidence *evidence
	contents contents
	key      *vault.Vault
	current  bool     // key is the one in use, not an older one
	broken   []string // what can't be decrypted although the key is right
}

// examine checks a backup from top to bottom. It fails if no key at hand opens it.
func (o *operator) examine(path string) (*examined, error) {
	d, schema, err := db.ReadOnly(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no file %s", path)
	} else if err != nil {
		return nil, err
	}
	x := &examined{db: d}
	err = func() error {
		if err := db.Check(d, true); err != nil {
			return err
		}
		if x.evidence, err = gatherEvidence(d, schema); err != nil {
			return err
		}
		if x.contents, err = readContents(d, schema); err != nil {
			return err
		}
		keys, err := vault.Find(o.cfg.DataDir)
		if err != nil {
			return err
		}
		for i, v := range append(keys, vault.Older(o.cfg.DataDir)...) {
			if x.evidence.fits(v) {
				x.key, x.current = v, i < len(keys)
				x.broken, err = opensWith(d, v, x.evidence)
				return err
			}
		}
		need := ""
		if x.evidence.check != nil {
			need = " with the id " + x.evidence.check.ID
		}
		if len(keys) == 0 {
			return fmt.Errorf("the file is intact, but there is no master key here to open it with. Put the key%s into %s or into %s first", need, vault.File(absDir(o.cfg.DataDir)), vault.EnvKey)
		}
		return fmt.Errorf("the file is intact, but your master key doesn't open it. Yours has the id %s; this backup needs the key%s. If you changed the key since then, set %s to the older one", keys[0].ID(), orDefault(need, " it was made with"), vault.EnvOld)
	}()
	if err != nil {
		d.Close()
		return nil, err
	}
	return x, nil
}

func (o *operator) verify(path string) error {
	x, err := o.examine(path)
	if err != nil {
		return fmt.Errorf("%s can't be used: %w", path, err)
	}
	x.db.Close()
	o.printf("%s is a good backup: the file is intact and the master key %s opens it.\nIt holds %s.\n", path, x.key.ID(), x.contents)
	tellBroken(o.out, x.broken)
	if !x.current {
		o.printf("It was made before the master key was changed. That older key is still in %s; keep it as long as you keep this backup.\n", x.key.Origin)
	}
	if x.contents.Schema < db.Latest() {
		o.printf("It is from an older version of envx (schema %d, this version uses %d) and is upgraded when the server starts with it.\n", x.contents.Schema, db.Latest())
	}
	return nil
}

func (o *operator) stopFirst(what string) (*os.File, error) {
	if st, err := os.Stat(o.cfg.DataDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("there is no folder %s. Set ENVX_DATA_DIR to the data folder of your server", absDir(o.cfg.DataDir))
	}
	l, err := fsx.Lock(filepath.Join(o.cfg.DataDir, "envx.lock"))
	if errors.Is(err, fsx.ErrLocked) {
		return nil, fmt.Errorf("the server is running on %s. Stop it first, then %s. Nothing was changed", absDir(o.cfg.DataDir), what)
	}
	return l, err
}

// restore replaces the database with a backup. The current one stays beside it, and at no moment is there no
// database at all: a server starting right then would begin with an empty one.
func (o *operator) restore(path string) error {
	lock, err := o.stopFirst("restore the backup")
	if err != nil {
		return err
	}
	defer lock.Close()
	x, err := o.examine(path)
	if err != nil {
		return fmt.Errorf("%s can't be used: %w. Nothing was changed", path, err)
	}
	defer x.db.Close()
	dir := absDir(o.cfg.DataDir)
	live, next := filepath.Join(dir, db.File), filepath.Join(dir, "envx-restoring.db")
	dropStaleCopies(dir)
	os.Remove(next) // from a try that was interrupted; it is only ever a copy
	if _, err := copyDatabase(context.Background(), x.db, next, func(c *sql.DB, schema int) error { return nil }); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	defer os.Remove(next)
	if err := o.prepare(next, x); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	kept, err := setAside(live, filepath.Join(dir, "envx-replaced-"+stamp+".db"))
	if err != nil {
		return fmt.Errorf("could not keep the current database: %w. Nothing was changed", err)
	}
	if err := os.Rename(next, live); err != nil {
		return err
	}
	if err := fsx.SyncDir(dir); err != nil {
		return err
	}
	o.printf("Restored %s.\nIt holds %s.\n", path, x.contents)
	tellBroken(o.out, x.broken)
	if kept != "" {
		o.printf("The database from before is kept in %s. Delete it when you are sure you don't need it.\n", kept)
	}
	// opening it like the server does upgrades an older backup and proves that everything fits together
	d, _, err := openStore(o.cfg.DataDir)
	if err == nil {
		d.Close()
		var a *App
		if a, err = openApp(o.cfg); err == nil {
			o.unlogged(a.audit(console, "", "", "server.restore", filepath.Base(path), "state of "+when(x.contents.LastChange)))
			a.close()
		}
	}
	if err != nil {
		return fmt.Errorf("the backup is in place but does not open: %w", err)
	}
	o.printf(`Everybody has to sign in again. Everything else is as it was then, so check what changed since:
  - access tokens that were revoked work again, and people who were removed or turned off are back
  - variables that were replaced have their old values
Start the server now.
`)
	return nil
}

// prepare makes a restored copy fit for use: it belongs to the current master key, and sessions that were ended
// after the backup was made don't come back.
func (o *operator) prepare(path string, x *examined) error {
	d, _, err := db.Existing(path)
	if err != nil {
		return err
	}
	defer d.Close()
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM tokens WHERE kind<>'service'`); err != nil {
		return err
	}
	for _, t := range []string{"app_tokens", "app_grants"} { // Claude and other apps; older backups have none
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, t).Scan(&n); err != nil {
			return err
		} else if n > 0 {
			if _, err := tx.Exec(`DELETE FROM ` + t); err != nil {
				return err
			}
		}
	}
	if x.evidence.schema >= 3 {
		if _, err := tx.Exec(`DELETE FROM resets`); err != nil {
			return err
		}
	}
	if !x.current {
		keys, err := vault.Find(o.cfg.DataDir)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return fmt.Errorf("the current master key is missing; put it back first")
		}
		if _, err := resealMaster(tx, x.key, keys[0]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// setAside keeps a file under another name while it stays in place under its own.
func setAside(live, kept string) (string, error) {
	if _, err := os.Stat(live); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	// everything into one file, so that no part of the old database can mix with the new one
	if d, _, err := db.Existing(live); err == nil {
		d.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		d.Close()
	}
	if err := os.Link(live, kept); err != nil { // some file systems have no links
		if err := copyFile(live, kept); err != nil {
			os.Remove(kept)
			return "", err
		}
	}
	for _, s := range []string{"-wal", "-shm"} { // only left when the old database is damaged
		if err := os.Rename(live+s, kept+s); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	return kept, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	fsx.MatchOwner(dst)
	return err
}

// ---------- the master key ----------

// afterCommit lets a test stop a rotation at the worst moment.
var afterCommit = func() error { return nil }

func (o *operator) rotateKey() error {
	lock, err := o.stopFirst("change the key")
	if err != nil {
		return err
	}
	defer lock.Close()
	d, e, err := openFound(o.cfg)
	if err != nil {
		return err
	}
	defer d.Close()
	a, err := appOn(o.cfg, d, e)
	if err != nil {
		return err
	}
	defer a.stop()
	old := a.v
	if old.Origin.Next { // an earlier rotation got as far as the database; only the key isn't in its place yet
		o.printf("The database uses the new key already.\n")
		return o.finishRotation(old, nil)
	}
	next, err := vault.Next(o.cfg.DataDir, old)
	if err != nil {
		return err
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	n, err := resealMaster(tx, old, next)
	if err != nil {
		return fmt.Errorf("%w with the current master key, so the key was not changed. Without another key that opens it, it is lost: delete it in the web app (for good, not only to the trash) and run this again", err)
	}
	if err := a.writeEvent(tx, newEvent(console, "", "", "server.key.rotate", "master key", old.ID()+" → "+next.ID()), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// The change has to be on the disk before the old key goes: SQLite may keep it in its log for a while.
	if _, err := d.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return err
	}
	if err := afterCommit(); err != nil {
		return err
	}
	o.printf("Everything that depends on the master key was encrypted again: %s.\n", plural(n, "entry", "entries"))
	return o.finishRotation(next, old)
}

// finishRotation puts the key in its place, or says how to. old is nil after an interruption.
func (o *operator) finishRotation(v, old *vault.Vault) error {
	if v.Origin.Env != "" {
		o.printf("The new master key is %s.\nSet %s to the value of %s, remove %s, and start the server.\n", v.ID(), vault.EnvKey, v.Origin.Env, v.Origin.Env)
		if old != nil && old.Origin.File != "" {
			kept, err := vault.Retire(o.cfg.DataDir)
			if err != nil {
				return err
			}
			o.printf("The old key file is now %s.\n", kept)
		}
		o.printf("Keep the old key as long as you keep backups from before today.\n")
		return nil
	}
	kept, err := vault.Promote(o.cfg.DataDir, v)
	if err != nil {
		return fmt.Errorf("the database uses the new key already, but the file could not be put in place: %w. Start the server or run this again to finish", err)
	}
	o.printf("The new master key (%s) is in %s. Copy it to a safe place now.\n", v.ID(), o.keyPlace(v))
	if kept != "" {
		o.printf("The old one is kept in %s, because backups from before today need it. Delete it together with the last of them.\n", kept)
	}
	return nil
}
