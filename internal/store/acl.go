package store

// icaclsRestrictArgs returns language-independent icacls arguments for a directory.
func icaclsRestrictArgs(path string) []string {
	return []string{path, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F"}
}

// icaclsRestrictFileArgs returns language-independent icacls arguments for a file.
func icaclsRestrictFileArgs(path string) []string {
	return []string{path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "/grant:r", "*S-1-5-32-544:F"}
}

func trustedDataDirOwner(sid string) bool {
	return sid == "S-1-5-18" || sid == "S-1-5-32-544"
}
