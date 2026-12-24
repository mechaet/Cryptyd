package version

const (
	Name    = "CertPilot"
	Version = "1.0.0"
)

func UserAgent(osName, arch string) string {
	return Name + "/" + Version + " (" + osName + "/" + arch + ")"
}
