//go:build linux

package supervisor

func processGroupExited(processGroup int) bool {
	if processGroup <= 0 {
		return false
	}
	liveMembers, liveDescendants, err := linuxProcessGroupAndDescendantsStatus(processGroup, nil)
	return err == nil && len(liveMembers) == 0 && len(liveDescendants) == 0
}
