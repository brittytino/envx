package cli

import (
	"fmt"
	"strings"

	"github.com/brittytino/envx/internal/brand"
)

// command is one entry of the help. Its flags are declared where they are used.
type command struct {
	group   string
	name    string // "token create"
	args    string // what is written after it
	short   string
	long    string // more, for `envx help <command>`
	example string
	run     func([]string)
	also    []string // other names
}

var groups = []string{"Getting started", "Every day", "Going back", "Your own values", "Access and approval", "CI and servers", "Organization", "Checking", "Running the server", "More"}

// nouns describes words that have several commands. Alone, each means its list (or status).
var nouns = map[string]string{
	"access":   "ask for temporary access to an environment, and answer requests",
	"changes":  "review changes to environments that need approval",
	"github":   "keep GitHub Actions secrets up to date",
	"personal": "keep your own value for a variable, for example your own database",
	"services": "the parts of a monorepo, each with its own variables",
	"token":    "read-only tokens for CI and servers",
	"trash":    "deleted projects, environments and services",
	"trust":    "let a CI job in without a stored token",
}

var commands []command

func init() {
	commands = []command{
		{"Getting started", "login", "", "sign in to a server, once per computer",
			"Opens your browser. Say yes there, and this terminal is signed in. It works with a password, GitHub and single sign-on.\nOver SSH it shows a short code instead, which you type on any computer or phone.\nTo do without a browser, add --email. Without a terminal, the password is then read from standard input.",
			"envx login --server https://env.example.com", cmdLogin, nil},
		{"Getting started", "logout", "", "sign out on this computer", "", "envx logout", cmdLogout, nil},
		{"Getting started", "whoami", "", "who you are, and in which organizations", "", "envx whoami", cmdWhoami, nil},
		{"Getting started", "init", "", "link this folder to a project (writes .envx.json, which is safe to commit)",
			"With --scan it finds every .env file, also in sub-folders, creates the services and uploads the values. Files for environments that are closed to you are skipped and named.",
			"envx init --create --scan", cmdInit, nil},
		{"Getting started", "open", "", "open the project in the web app", "", "envx open -e stage", cmdOpen, nil},
		{"Getting started", "doctor", "", "check the sign-in, the server, .envx.json and your .env files", "Shows names, never values. The exit code is 1 if something needs fixing.", "envx doctor", cmdDoctor, nil},

		{"Every day", "run", "-- <command>", "run a command with the variables, nothing is written to disk",
			"The command keeps its exit code and gets all signals. Variables that change how programs start (PATH, NODE_OPTIONS, BASH_ENV …) are left out unless you add --allow-unsafe: with them, a teammate could run code on your computer.\nWhen an AI tool such as Claude Code or Cursor runs it, secrets in the output are replaced by their names. This prevents accidents; it can't stop a program that wants to reveal a value.",
			"envx run -- npm run dev", cmdRun, nil},
		{"Every day", "pull", "", "write the variables to .env, or in another format",
			"Formats: dotenv, json, yaml, shell, github ($GITHUB_ENV), docker (docker run --env-file), k8s (a Secret). dotenv goes to the file .env, everything else to standard output; -o names a file.",
			"envx pull --format k8s | kubectl apply --server-side -f -", cmdPull, nil},
		{"Every day", "push", "[file]", "upload a .env file (default .env)",
			"Your own values (envx personal) and unchanged shared variables stay out of it.",
			"envx push .env.stage -e stage", cmdPush, nil},
		{"Every day", "set", "KEY[=VALUE] ...", "set variables",
			"Without =VALUE the value is asked for, or read from standard input, so it doesn't end up in your shell's history.",
			"envx set API_KEY --note \"Stripe, live mode\" --rotate 90", cmdSet, nil},
		{"Every day", "unset", "KEY ...", "delete variables", "", "envx unset OLD_KEY", cmdUnset, nil},
		{"Every day", "get", "KEY", "print one value", "", "envx get DATABASE_URL -e stage", cmdGet, nil},
		{"Every day", "ls", "", "list the variables (values only with --reveal)", "", "envx ls -e main --due", cmdLs, []string{"list"}},
		{"Every day", "meta", "KEY", "note what a variable is for and how often to replace it", "Without flags it shows both.", "envx meta API_KEY --note \"Stripe, live mode\" --rotate 90", cmdMeta, nil},
		{"Every day", "diff", "<env> <env>", "names that are missing or different between two environments", "If one of them is closed to you, it compares the names only.", "envx diff stage main", cmdDiff, nil},
		{"Every day", "promote", "<from> <to> [KEY ...]", "move variables along dev -> stage -> main",
			"Adds what is missing. Name keys to choose, or use --changed to include different values. With --ask it carries over the names only and asks for each value, so that main doesn't get the keys of stage.",
			"envx promote dev stage", cmdPromote, nil},
		{"Every day", "services list", "", "list the services", "", "envx services", cmdServicesList, []string{"services ls"}},
		{"Every day", "services add", "<name> <folder>", "add a service", "", "envx services add api apps/api", cmdServicesAdd, nil},

		{"Going back", "history", "KEY", "earlier versions of a variable", "", "envx history DATABASE_URL", cmdHistory, nil},
		{"Going back", "rollback", "KEY <version>", "bring back an earlier version", "Also restores a deleted variable.", "envx rollback DATABASE_URL 3", cmdRollback, nil},
		{"Going back", "deleted", "", "variables that were deleted and can come back", "", "envx deleted -e stage", cmdDeleted, nil},
		{"Going back", "restore", "[--at <time>]", "put a whole environment back to how it was",
			"Without --at it lists the moments something changed. Shows the names that would change and asks first. Times: \"2 hours ago\", 7d, 2026-05-31T14:00:00Z.",
			"envx restore --at \"2 hours ago\" -e stage", cmdRestore, nil},
		{"Going back", "trash list", "", "deleted projects, environments and services", "", "envx trash", cmdTrashList, []string{"trash ls"}},
		{"Going back", "trash restore", "<id>", "bring one back", "", "envx trash restore k3v9", cmdTrashRestore, nil},

		{"Your own values", "personal list", "", "your own values", "Only you see and use them.", "envx personal", cmdPersonalList, []string{"personal ls"}},
		{"Your own values", "personal set", "KEY[=VALUE] ...", "use your own value instead of the team's", "", "envx personal set DATABASE_URL=postgres://localhost/me", cmdPersonalSet, nil},
		{"Your own values", "personal unset", "KEY ...", "use the team's value again", "", "envx personal unset DATABASE_URL", cmdPersonalUnset, nil},

		{"Access and approval", "approvals", "", "everything that waits for your decision", "", "envx approvals", cmdApprovals, []string{"inbox"}},
		{"Access and approval", "access list", "", "requests for temporary access", "", "envx access", cmdAccessList, []string{"access ls"}},
		{"Access and approval", "access request", "", "ask for temporary access (default: reading main)", "", "envx access request -e main --reason \"debugging the checkout\" --hours 4", cmdAccessRequest, nil},
		{"Access and approval", "access approve", "<id>", "allow it", "", "envx access approve k3v9", func(a []string) { cmdAccessDecide("approve", a) }, nil},
		{"Access and approval", "access deny", "<id>", "refuse it, or take back your own request", "", "envx access deny k3v9", func(a []string) { cmdAccessDecide("deny", a) }, nil},
		{"Access and approval", "access revoke", "<id>", "end it early", "", "envx access revoke k3v9", func(a []string) { cmdAccessDecide("revoke", a) }, nil},
		{"Access and approval", "changes list", "", "changes that wait for approval", "", "envx changes", cmdChangesList, []string{"changes ls"}},
		{"Access and approval", "changes show", "<id>", "what a change would do (values only with --reveal)", "", "envx changes show k3v9", cmdChangesShow, nil},
		{"Access and approval", "changes approve", "<id>", "apply it", "", "envx changes approve k3v9", func(a []string) { cmdChangesDecide("approve", a) }, nil},
		{"Access and approval", "changes reject", "<id>", "refuse it, or take back your own", "", "envx changes reject k3v9 --note \"use the new key\"", func(a []string) { cmdChangesDecide("reject", a) }, nil},

		{"CI and servers", "export", "", "print the variables (the same as pull --stdout)", "", "eval \"$(envx export --format shell)\"", cmdExport, nil},
		{"CI and servers", "token list", "", "list the project's tokens", "", "envx token", cmdTokenList, []string{"token ls"}},
		{"CI and servers", "token create", "--name <name>", "create a read-only token, shown once", "", "envx token create --name deploy -e main -s api --expires 90", cmdTokenCreate, nil},
		{"CI and servers", "token revoke", "<id or name>", "stop a token at once", "", "envx token revoke deploy", cmdTokenRevoke, []string{"token rm"}},
		{"CI and servers", "trust list", "", "CI jobs that get in without a stored token", "", "envx trust", cmdTrustList, []string{"trust ls"}},
		{"CI and servers", "trust add", "<github|gitlab|custom> <repository>", "trust a repository's pipelines", "They may read what -e and -s name, nothing else.\n--ref takes a branch (main, release/*), a tag (tag:v*), a GitHub or GitLab environment (env:production), or the words protected and pull_request. Pull requests are only let in by pull_request: give them dev, never main, because their code may come from a stranger.", "envx trust add github acme/shop -e main --ref main", cmdTrustAdd, nil},
		{"CI and servers", "trust remove", "<id or name>", "stop trusting it", "", "envx trust remove k3v9", cmdTrustRemove, []string{"trust rm"}},
		{"CI and servers", "ci-token", "", "print a 15 minute token for this CI job", "For jobs that call envx several times. The project has to trust the repository, see envx trust add.", "export ENVX_TOKEN=$(envx ci-token -e main)", cmdCIToken, nil},
		{"CI and servers", "github status", "", "what is connected and when it was last updated", "", "envx github", cmdGitHubStatus, []string{"github list", "github ls"}},
		{"CI and servers", "github connect", "<owner/repo>", "connect a repository", "The GitHub token needs \"Secrets: Read and write\", and \"Administration: write\" only for GitHub environments. It is asked for, or taken from ENVX_GITHUB_TOKEN.", "envx github connect acme/shop", cmdGitHubConnect, nil},
		{"CI and servers", "github add", "", "send an environment to the repository's secrets", "", "envx github add -e main -s api --prefix API_", cmdGitHubAdd, nil},
		{"CI and servers", "github remove", "<id>", "stop sending one", "", "envx github remove k3v9 --purge", cmdGitHubRemove, nil},
		{"CI and servers", "github sync", "", "update the secrets now", "", "envx github sync", cmdGitHubSync, nil},
		{"CI and servers", "github disconnect", "", "disconnect the repository", "", "envx github disconnect", cmdGitHubDisconnect, nil},

		{"Organization", "orgs", "", "your organizations", "", "envx orgs", cmdOrgs, nil},
		{"Organization", "projects", "", "projects you can see", "", "envx projects --org acme", cmdProjects, nil},
		{"Organization", "members", "", "who is in the organization", "", "envx members --org acme", cmdMembers, nil},
		{"Organization", "invite", "<email>", "invite somebody", "", "envx invite ana@example.com --role member", cmdInvite, nil},
		{"Organization", "audit", "", "who did what", "", "envx audit --since 7d --action secrets.update", cmdAudit, nil},
		{"Organization", "insights", "", "a short summary of the organization's state", "", "envx insights --days 30", cmdInsights, nil},

		{"Checking", "scan", "", "find real values that leaked into this git repository",
			"The exit code is 1 if there are any.\nWith --staged it sends the added lines to your own envx server, which answers with names, and it also knows what the keys of well-known providers look like. A commit is never blocked because the server can't be reached. End a line with envx:allow if it is meant to be there.",
			"envx scan --hook", cmdScan, nil},
		{"Checking", "check", "", "is everything there that the code needs?",
			"Looks for required variables without a value, values of the wrong kind, and names that the code reads but envx doesn't have. The exit code is 1 for the first two, and with --strict for all three. In a monorepo it checks every service.",
			"envx check -e main", cmdCheck, nil},
		{"Checking", "require", "[KEY ...]", "say which variables the code needs",
			"envx then warns when one is missing, and waits with starting a deployment. Without names it lists the rules. Rules hold no values, everybody in the project sees them.",
			"envx require STRIPE_KEY --in stage,main --about \"Payments\"", cmdRequire, nil},
		{"Checking", "example", "", "write .env.example, or TypeScript types, with names and no values", "", "envx example --check", cmdExample, nil},

		{"More", "completion", "<bash|zsh|fish|powershell>", "completion for your shell",
			"bash:        eval \"$(envx completion bash)\"  in ~/.bashrc\nzsh:         eval \"$(envx completion zsh)\"  in ~/.zshrc, after compinit\nfish:        envx completion fish > ~/.config/fish/completions/envx.fish\npowershell:  envx completion powershell | Out-String | Invoke-Expression  in $PROFILE",
			"eval \"$(envx completion bash)\"", cmdCompletion, nil},
		{"More", "help", "[command]", "this text, or more about one command", "", "envx help set", cmdHelp, nil},
		{"More", "version", "", "the version of this program", "", "envx version", cmdVersion, nil},
	}
}

// serverSide are the commands main handles before this package is asked. They run on the server itself.
var serverSide = []string{
	"server                     start the server",
	"admin <command>            reset a password, back up, test email (envx admin alone lists them)",
	"keygen                     make a master key",
}

const variables = `ENVX_SERVER    the server          ENVX_TOKEN    a token instead of a sign-in
ENVX_ENV       the environment     ENVX_SERVICE  the service
ENVX_INSECURE  1 allows http:// to a server in your own private network`

// find looks up the command that args start with. A noun alone means its list.
func find(args []string) (*command, []string) {
	named := func(name string) *command {
		for i := range commands {
			if commands[i].name == name {
				return &commands[i]
			}
			for _, a := range commands[i].also {
				if a == name {
					return &commands[i]
				}
			}
		}
		return nil
	}
	if args[0] == "gh" {
		args = append([]string{"github"}, args[1:]...)
	}
	if args[0] == "__complete" {
		return &command{name: "__complete", run: complete}, args[1:]
	}
	if _, noun := nouns[args[0]]; noun {
		if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
			return named(args[0] + " " + args[1]), args[2:]
		}
		if c := named(args[0] + " list"); c != nil {
			return c, args[1:]
		}
	}
	return named(args[0]), args[1:]
}

func unknown(args []string) {
	word := clean(args[0])
	if _, noun := nouns[args[0]]; noun {
		panic(usageError{fmt.Sprintf("%s has no command %q\n%s", word, clean(args[1]), nounHelp(args[0]))})
	}
	panic(usageError{fmt.Sprintf("unknown command %q. See: envx help", word)})
}

func (c *command) usage() string { return strings.TrimSpace(brand.Name + " " + c.name + " " + c.args) }

// options returns the command's flags without running it.
func (c *command) options() (flags []flagDoc) {
	old := inspect
	inspect = func(x *common) { flags = x.flags }
	defer func() {
		inspect = old
		if r := recover(); r != nil {
			if _, ok := r.(inspected); !ok {
				panic(r)
			}
		}
	}()
	c.run(nil)
	return
}

func (f flagDoc) String() string {
	var out []string
	for _, n := range strings.Fields(f.names) {
		if len(n) == 1 {
			out = append(out, "-"+n)
		} else {
			out = append(out, "--"+n)
		}
	}
	s := strings.Join(out, ", ")
	if f.arg != "" {
		s += " <" + f.arg + ">"
	}
	return s
}

func (c *command) help() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n%s\n", c.usage(), sentence(c.short))
	if c.long != "" {
		b.WriteString(wrap(c.long, 100) + "\n")
	}
	if fl := c.options(); len(fl) > 0 {
		b.WriteString("\nFlags\n")
		for _, f := range fl {
			fmt.Fprintf(&b, "  %-26s %s\n", f, f.usage)
		}
	}
	fmt.Fprintf(&b, "\nExample\n  %s\n", c.example)
	return b.String()
}

func sentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] + "." }

func wrap(s string, width int) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "  ") { // laid out by hand
			out = append(out, line)
			continue
		}
		cur := ""
		for _, w := range strings.Fields(line) {
			if cur != "" && len(cur)+1+len(w) > width {
				out = append(out, cur)
				cur = ""
			}
			cur = strings.TrimSpace(cur + " " + w)
		}
		out = append(out, cur)
	}
	return strings.Join(out, "\n")
}

func nounHelp(noun string) string {
	var b strings.Builder
	for _, c := range commands {
		if strings.HasPrefix(c.name, noun+" ") {
			fmt.Fprintf(&b, "  %-48s %s\n", c.usage(), c.short)
		}
	}
	return b.String()
}

func overview() string {
	var b strings.Builder
	b.WriteString("envx: share environment variables with your whole team.\n\nUsage: envx <command> [flags]\n")
	for _, g := range groups {
		b.WriteString("\n" + g + "\n")
		if g == "Running the server" {
			b.WriteString("  " + strings.Join(serverSide, "\n  ") + "\n")
		}
		done := map[string]bool{}
		for _, c := range commands {
			if c.group != g {
				continue
			}
			name, short := strings.TrimSpace(c.name+" "+c.args), c.short
			if noun, _, sub := strings.Cut(c.name, " "); sub {
				if done[noun] {
					continue
				}
				done[noun] = true
				var verbs []string
				for _, x := range commands {
					if n, v, _ := strings.Cut(x.name, " "); n == noun {
						verbs = append(verbs, v)
					}
				}
				name, short = noun+" "+strings.Join(verbs, "|"), nouns[noun]
			}
			if len(name) > 26 {
				name += "\n" + strings.Repeat(" ", 29)
				fmt.Fprintf(&b, "  %s%s\n", name, short)
				continue
			}
			fmt.Fprintf(&b, "  %-26s %s\n", name, short)
		}
	}
	b.WriteString("\nMost commands take -e <environment> and -s <service>; every list takes --json.\n" +
		"-e auto chooses by git branch: main -> main, stage -> stage, anything else -> dev.\n\n" + variables + "\n\nMore about one command: envx help <command>\n")
	return b.String()
}

func cmdHelp(args []string) {
	c := &common{}
	if inspect != nil {
		c.parse(nil)
	}
	if len(args) == 0 {
		fmt.Print(overview())
		return
	}
	if _, noun := nouns[args[0]]; noun && len(args) == 1 {
		fmt.Printf("envx %s: %s\n\n%s\nMore about one: envx help %s <command>\n", args[0], nouns[args[0]], nounHelp(args[0]), args[0])
		return
	}
	x, _ := find(args)
	if x == nil {
		unknown(args)
	}
	fmt.Print(x.help())
}

func cmdVersion(args []string) {
	c := &common{}
	if inspect != nil {
		c.parse(nil)
	}
	fmt.Println(brand.Name, brand.Version)
}

// markdown renders docs/CLI.md.
func markdown() string {
	var b strings.Builder
	b.WriteString("# Commands\n\nThis page is made from the program's own help (`envx help <command>`), so it can't disagree with it.\n" +
		"To update it: `ENVX_UPDATE_DOCS=1 go test ./internal/cli -run TestDocs`.\n\n" +
		"`envx <command> [flags]`. Flags can stand anywhere. Every list takes `--json`. Commands about variables take:\n\n")
	for _, f := range newScoped().flags {
		fmt.Fprintf(&b, "- `%s` %s\n", f, f.usage)
	}
	b.WriteString("\nWithout a terminal (scripts, CI) no command waits for an answer: it goes on where that is safe, or stops and names the flag to add.\n" +
		"Values are shown only by `get`, `export`, `pull --stdout` and with `--reveal`. The exit code is 0 if it worked, 1 if it didn't, 2 if the command was written wrongly.\n\n" +
		"| Variable | |\n|---|---|\n| `ENVX_SERVER` | the server |\n| `ENVX_TOKEN` | a token instead of a sign-in |\n| `ENVX_PROJECT` | `organization/project`, where there is no `.envx.json` |\n| `ENVX_ENV`, `ENVX_SERVICE` | the environment and the service |\n| `ENVX_OIDC_TOKEN` | the identity token of a CI job, on GitLab and others |\n" +
		"| `ENVX_INSECURE` | `1` allows `http://` to a server in your own private network |\n\n" +
		"A token or password is only sent to a server you named yourself (`--server`, `ENVX_SERVER`) or signed in to before. If only the repository's `.envx.json` names it, envx asks first, because a pull request can change that file.\n")
	usual := map[string]bool{}
	for _, f := range newScoped().flags {
		usual[f.names] = true
	}
	for _, g := range groups {
		fmt.Fprintf(&b, "\n## %s\n", g)
		if g == "Running the server" {
			b.WriteString("\n```\n")
			for _, s := range serverSide {
				b.WriteString("envx " + s + "\n")
			}
			b.WriteString("```\n")
		}
		for _, c := range commands {
			if c.group != g {
				continue
			}
			fmt.Fprintf(&b, "\n### `%s`\n\n%s", c.usage(), sentence(c.short))
			if strings.Contains(c.long, "  ") {
				b.WriteString("\n\n```\n" + c.long + "\n```")
			} else if c.long != "" {
				b.WriteString(" " + strings.ReplaceAll(c.long, "\n", " "))
			}
			b.WriteString("\n\n")
			for _, f := range c.options() {
				if !usual[f.names] {
					fmt.Fprintf(&b, "- `%s` %s\n", f, f.usage)
				}
			}
			fmt.Fprintf(&b, "\n```bash\n%s\n```\n", c.example)
		}
	}
	return strings.ReplaceAll(b.String(), "\n\n\n", "\n\n")
}

// ---------- completion ----------

func cmdCompletion(args []string) {
	c := &common{}
	if inspect != nil {
		c.parse(nil)
	}
	if len(args) != 1 || completions[args[0]] == "" {
		misuse("name your shell")
	}
	fmt.Print(completions[args[0]])
}

// The scripts only pass on what was typed; the answers come from `envx __complete`, which never uses the network.
var completions = map[string]string{
	"bash": `_envx() {
  local cur=${COMP_WORDS[COMP_CWORD]} IFS=$'\n'
  COMPREPLY=($(compgen -W "$(envx __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)" -- "$cur"))
}
complete -o default -F _envx envx
`,
	"zsh": `_envx() {
  local -a found
  found=("${(@f)$(envx __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
  if [[ -n "$found" ]]; then compadd -- $found; else _files; fi
}
compdef _envx envx
`,
	"fish": `complete -c envx -f -n 'test -n "$(__envx_words)"' -a '(__envx_words)'
function __envx_words
  set -l words (commandline -opc) (commandline -ct)
  envx __complete $words[2..-1] 2>/dev/null
end
`,
	"powershell": `Register-ArgumentCompleter -Native -CommandName envx -ScriptBlock {
  param($word, $ast, $cursor)
  $words = @($ast.CommandElements | Select-Object -Skip 1 | ForEach-Object { "$_" })
  if ($word -eq '') { $words += '""' }
  envx __complete @words 2>$null | Where-Object { $_ -like "$word*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}
`,
}

// complete prints what could stand in the place of the last word.
func complete(words []string) {
	if len(words) == 0 {
		words = []string{""}
	}
	done, cur := words[:len(words)-1], words[len(words)-1]
	if cur == `""` { // PowerShell can't pass an empty word
		cur = ""
	}
	seen := map[string]bool{}
	offer := func(list ...string) {
		for _, s := range list {
			if strings.HasPrefix(s, cur) && s != "" && !seen[s] {
				seen[s] = true
				fmt.Println(s)
			}
		}
	}
	prev := ""
	if len(done) > 0 {
		prev = done[len(done)-1]
	}
	for _, w := range done {
		if w == "--" {
			return // the command to run, files are the better guess
		}
	}
	switch prev {
	case "-e", "--env":
		offer("dev", "stage", "main", "auto")
		return
	case "-s", "--service":
		offer("shared")
		if pf, _, _ := here(); pf != nil {
			offer(pf.names()...)
		}
		return
	case "--format":
		offer(formats...)
		return
	case "--role":
		offer("viewer", "member", "admin", "guest", "owner")
		return
	}
	help := len(done) > 0 && done[0] == "help"
	if help {
		done = done[1:]
	}
	if len(done) == 0 {
		for _, c := range commands {
			offer(strings.Fields(c.name)[0])
		}
		if !help {
			offer("server", "admin", "keygen")
		}
		return
	}
	if _, noun := nouns[done[0]]; noun && len(done) == 1 && !strings.HasPrefix(cur, "-") {
		for _, c := range commands {
			if n, verb, _ := strings.Cut(c.name, " "); n == done[0] {
				offer(verb)
			}
		}
		return
	}
	c, _ := find(done)
	if c == nil || help {
		return
	}
	if strings.HasPrefix(cur, "-") {
		for _, f := range c.options() {
			for _, n := range strings.Fields(f.names) {
				if len(n) > 1 {
					offer("--" + n)
				}
			}
		}
		return
	}
	switch c.name {
	case "completion":
		offer("bash", "zsh", "fish", "powershell")
	case "diff", "promote":
		if len(done) < 3 {
			offer("dev", "stage", "main")
		}
	case "trust add":
		offer("github", "gitlab", "custom")
	}
}
