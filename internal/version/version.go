package version

const (
	Name    = "Cryptyd"
	Version = "0.8.1"
)

func UserAgent(osName, arch string) string {
	return Name + "/" + Version + " (" + osName + "/" + arch + ")"
}
