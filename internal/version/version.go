package version

import "fmt"

var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

func Full() string {
	if Commit == "none" || Commit == "" {
		return fmt.Sprintf("rodelacheck %s", Version)
	}
	return fmt.Sprintf("rodelacheck %s (%s, %s)", Version, Commit, Date)
}
