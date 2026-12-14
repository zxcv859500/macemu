//go:build linux

package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// QEMUProcessContainmentLinuxPIDNamespace uses an unprivileged user namespace
// and a child PID namespace whose init owns the complete QEMU process tree.
const QEMUProcessContainmentLinuxPIDNamespace = "linux_pid_namespace"

// DefaultQEMUProcessContainment selects PID namespace containment for new
// Linux runs. Capability is checked by Start immediately before QEMU launch.
func DefaultQEMUProcessContainment(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("supervisor: nil process-containment probe context")
	}
	return QEMUProcessContainmentLinuxPIDNamespace, nil
}

func checkQEMUProcessContainment(ctx context.Context, containment string) error {
	if ctx == nil {
		return errors.New("supervisor: nil process-containment context")
	}
	if err := validateQEMUProcessContainment(containment); err != nil {
		return err
	}
	if containment == QEMUProcessContainmentLinuxPIDNamespace {
		return probeLinuxPIDNamespace(ctx)
	}
	return nil
}

func probeLinuxPIDNamespace(ctx context.Context) error {
	unshare, err := trustedLinuxCommand("unshare")
	if err != nil {
		return fmt.Errorf("supervisor: Linux PID namespace requires trusted util-linux unshare: %w", err)
	}
	version, err := exec.Command(unshare, "--version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("supervisor: identify util-linux unshare: %w", err)
	}
	if !strings.Contains(string(version), "util-linux") {
		return fmt.Errorf("supervisor: unshare is not the util-linux implementation: %q", strings.TrimSpace(string(version)))
	}
	truePath, err := trustedLinuxCommand("true")
	if err != nil {
		return fmt.Errorf("supervisor: Linux PID namespace probe requires trusted true: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	command := exec.CommandContext(probeCtx, unshare, linuxPIDNamespaceArgs(truePath)...)
	if output, err := command.CombinedOutput(); err != nil {
		if probeCtx.Err() != nil {
			return fmt.Errorf("supervisor: Linux PID namespace probe: %w", probeCtx.Err())
		}
		message := strings.TrimSpace(string(output))
		if message != "" {
			return fmt.Errorf("supervisor: Linux PID namespace unavailable: %s: %w", message, err)
		}
		return fmt.Errorf("supervisor: Linux PID namespace unavailable: %w", err)
	}
	return nil
}

func trustedLinuxCommand(name string) (string, error) {
	if name == "" || filepath.Base(name) != name {
		return "", errors.New("invalid system command name")
	}
	for _, candidate := range []string{filepath.Join("/usr/bin", name), filepath.Join("/bin", name)} {
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		if directory := filepath.Dir(resolved); directory != "/usr/bin" && directory != "/bin" {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 {
			continue
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 {
			continue
		}
		return resolved, nil
	}
	return "", fmt.Errorf("root-owned, non-writable /usr/bin/%s or /bin/%s is unavailable", name, name)
}

func qemuCommand(program string, args []string, containment string) (*exec.Cmd, error) {
	switch containment {
	case "":
		return exec.Command(program, args...), nil
	case QEMUProcessContainmentLinuxPIDNamespace:
		unshare, err := trustedLinuxCommand("unshare")
		if err != nil {
			return nil, fmt.Errorf("find util-linux unshare: %w", err)
		}
		commandArgs := append(linuxPIDNamespaceArgs(program), args...)
		return exec.Command(unshare, commandArgs...), nil
	default:
		return nil, fmt.Errorf("unsupported process containment mode %q", containment)
	}
}

func qemuProcessSysProcAttrForContainment(containment string) *syscall.SysProcAttr {
	attributes := qemuProcessSysProcAttr()
	if containment == QEMUProcessContainmentLinuxPIDNamespace {
		// The namespace wrapper must die immediately so util-linux can kill
		// namespace init; namespace init's exit then kills all remaining tasks.
		attributes.Pdeathsig = syscall.SIGKILL
	}
	return attributes
}

func validateQEMUProcessContainment(containment string) error {
	switch containment {
	case "", QEMUProcessContainmentLinuxPIDNamespace:
		return nil
	default:
		return fmt.Errorf("supervisor config: unsupported process containment mode %q", containment)
	}
}

func linuxPIDNamespaceArgs(program string) []string {
	return []string{
		"--user", "--map-root-user", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", program,
	}
}
