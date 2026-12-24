package version

const (
	Name    = "Cryptyd"
	Version = "1.0.0"
)

func UserAgent(osName, arch string) string {
	return Name + "/" + Version + " (" + osName + "/" + arch + ")"
}
