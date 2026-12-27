package version

const (
	Name    = "Cryptyd"
	Version = "0.8.4"
)

func UserAgent(osName, arch string) string {
	return Name + "/" + Version + " (" + osName + "/" + arch + ")"
}
