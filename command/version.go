package command

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/orgmio/mio/v2/protocol"

	"github.com/spf13/cobra"
)

const Version = "2.2.4"
const ProtocolVersion = protocol.Version

func getVersion() *cobra.Command {
	var nameOnly bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print current version of mio",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			output := Version
			if !nameOnly {
				output = versionInfo()
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), output)
			return err
		},
	}
	cmd.Flags().BoolVarP(&nameOnly, "name", "n", false, "print version name only")
	return cmd
}

func versionInfo() string {
	revision, cgo := "", "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				revision = setting.Value
			case "CGO_ENABLED":
				cgo = map[string]string{"0": "disabled", "1": "enabled"}[setting.Value]
			}
		}
	}
	if revision == "" {
		revision = sourceRevision()
	}
	return fmt.Sprintf("mio version %s\nProtocol version: "+ProtocolVersion+"\n\nEnvironment: %s %s/%s\nRevision: %s\nCGO: %s",
		Version, runtime.Version(), runtime.GOOS, runtime.GOARCH, revision, cgo)
}

// go run 默认不写入提交号，按源码路径查找，避免读取工作目录下的其他仓库。
func sourceRevision() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok || !filepath.IsAbs(file) {
		return "unknown"
	}
	hash, err := exec.Command("git", "-C", filepath.Dir(file), "rev-parse", "--verify", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(hash))
}
