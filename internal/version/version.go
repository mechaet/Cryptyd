package version

const (
	Name    = "Cryptyd"
	Version = "0.7.0"
)

func UserAgent(osName, arch string) string {
	return Name + "/" + Version + " (" + osName + "/" + arch + ")"
}
