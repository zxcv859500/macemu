//go:build linux

package supervisor

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestProcessGroupExitedIgnoresZombieMembers(t *testing.T) {
	const helperEnv = "MACEMU_TEST_PROCESS_GROUP_ZOMBIE_HELPER=1"
	if os.Getenv("MACEMU_TEST_PROCESS_GROUP_ZOMBIE_HELPER") == "1" {
		os.Exit(0)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessGroupExitedIgnoresZombieMembers$")
	cmd.Env = append(os.Environ(), helperEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start zombie helper: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stat, err := readLinuxProcessStat(cmd.Process.Pid)
		if err == nil && stat.state == "Z" {
			if !processGroupExited(cmd.Process.Pid) {
				t.Fatalf("zombie-only process group %d was reported live", cmd.Process.Pid)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("helper process %d did not become a zombie before Wait", cmd.Process.Pid)
}
