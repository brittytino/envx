package dotenv

import "strings"

// Loader reports whether a variable can make a program run code or load files just by being set: shells,
// interpreters, dynamic linkers and git read these before anything else happens. A teammate who may edit an
// environment shouldn't get to run commands on everybody's machine that way.
func Loader(key string) bool {
	k := strings.ToUpper(key)
	for _, p := range []string{"LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "NPM_CONFIG_", "ENVX_"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return loaders[k]
}

var loaders = map[string]bool{
	"PATH": true, "HOME": true, "SHELL": true, "ENV": false, "BASH_ENV": true, "ZDOTDIR": true, "PROMPT_COMMAND": true, "IFS": true, "PS4": true,
	"NODE_OPTIONS": true, "NODE_PATH": true, "PYTHONSTARTUP": true, "PYTHONPATH": true, "PYTHONHOME": true, "PYTHONINSPECT": true,
	"PERL5OPT": true, "PERL5LIB": true, "PERL5DB": true, "RUBYOPT": true, "RUBYLIB": true, "BUNDLE_GEMFILE": false,
	"JAVA_TOOL_OPTIONS": true, "_JAVA_OPTIONS": true, "JDK_JAVA_OPTIONS": true, "MAVEN_OPTS": true, "GRADLE_OPTS": true,
	"PHPRC": true, "PHP_INI_SCAN_DIR": true, "GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_ASKPASS": true, "SSH_ASKPASS": true, "GIT_EXTERNAL_DIFF": true,
	"GIT_PAGER": true, "PAGER": true, "EDITOR": true, "VISUAL": true, "GIT_EDITOR": true, "BROWSER": true, "MAKEFLAGS": true, "GOFLAGS": true, "RUSTC_WRAPPER": true, "RUSTC": true,
	"DOTNET_STARTUP_HOOKS": true, "CORECLR_PROFILER_PATH": true, "COMSPEC": true, "PATHEXT": true, "PSMODULEPATH": true, "OPENSSL_CONF": true, "GCONV_PATH": true,
}
