package cve

import (
	"testing"
)

func TestCompareVersionDpkg(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"ubuntu backport newer", "1.18.0-6ubuntu14.5", "1.18.0-6ubuntu14.4", 1},
		{"ubuntu backport older", "1.18.0-6ubuntu14.3", "1.18.0-6ubuntu14.4", -1},
		{"ubuntu backport equal", "1.18.0-6ubuntu14.4", "1.18.0-6ubuntu14.4", 0},
		{"debian epoch beats higher upstream", "1:1.2.3-1", "2.0.0-1", 1},
		{"epoch ordering openssh", "1:8.9p1-3ubuntu0.9", "1:8.9p1-3ubuntu0.10", -1},
		{"tilde prerelease less than release", "1.0~rc1", "1.0", -1},
		{"tilde prerelease ordering", "1.0~rc1", "1.0~alpha", 1},
		{"dfsg suffix newer than bare", "1.0+dfsg1", "1.0", 1},
		{"ubuntu rev newer than bare rev", "1.0-1ubuntu2", "1.0-1", 1},
		{"python tilde release", "3.10.12-1~22.04.3", "3.10.12-1~22.04.4", -1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareVersion("dpkg", tc.a, tc.b)
			if got != tc.want {
				t.Fatalf("CompareVersion(dpkg, %q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestCompareVersionRPM(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"el9_2 newer than el9", "3.0.7-27.el9_2", "3.0.7-24.el9", 1},
		{"el9_4 patch newer", "3.0.7-28.el9_4", "3.0.7-27.el9_4", 1},
		{"rpm epoch wins", "1:3.0.7-27.el9_4", "3.0.7-28.el9_4", 1},
		{"rpm tilde prerelease", "1.0~rc1-1.el9", "1.0-1.el9", -1},
		{"rpm caret postrelease", "1.0^20240101git-1.el9", "1.0-1.el9", 1},
		{"httpd minor release", "2.4.57-10.el9_4", "2.4.57-11.el9_4.1", -1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareVersion("rpm", tc.a, tc.b)
			if got != tc.want {
				t.Fatalf("CompareVersion(rpm, %q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestCompareVersionSemVer(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"lodash vulnerable vs fixed", "4.17.20", "4.17.21", -1},
		{"leading v stripped", "v15.2.3", "15.2.3", 0},
		{"prerelease before stable", "1.0.0-rc.1", "1.0.0", -1},
		{"prerelease numeric ordering", "1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"build metadata ignored", "2.1.0+build.1", "2.1.0+build.2", 0},
		{"angular patch ordering", "21.2.19", "21.2.20", -1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareVersion("semver", tc.a, tc.b)
			if got != tc.want {
				t.Fatalf("CompareVersion(semver, %q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestCompareVersionAPK(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"busybox release", "1.36.1-r29", "1.36.1-r32", -1},
		{"openssl patch", "3.3.2-r1", "3.3.3-r0", -1},
		{"trailing letter", "1.1.1v-r0", "1.1.1w-r0", -1},
		{"rc before release", "2.0.0_rc1-r0", "2.0.0-r0", -1},
		{"p patch after release", "2.0.0_p1-r0", "2.0.0-r0", 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareVersion("apk", tc.a, tc.b)
			if got != tc.want {
				t.Fatalf("CompareVersion(apk, %q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestIsVersionAffected(t *testing.T) {
	if !IsVersionAffected("dpkg", "1.18.0-6ubuntu14.3", "", "1.18.0-6ubuntu14.4") {
		t.Fatal("expected unpatched Ubuntu nginx to be affected")
	}
	if IsVersionAffected("dpkg", "1.18.0-6ubuntu14.5", "", "1.18.0-6ubuntu14.4") {
		t.Fatal("expected patched Ubuntu nginx backport NOT to be affected")
	}
	if !IsVersionAffected("semver", "15.1.0", ">=14.0.0 <14.2.25 || >=15.0.0 <15.2.3", "15.2.3") {
		t.Fatal("expected next@15.1.0 to match OR branch range")
	}
	if IsVersionAffected("semver", "14.2.25", ">=14.0.0 <14.2.25 || >=15.0.0 <15.2.3", "15.2.3") {
		t.Fatal("expected next@14.2.25 NOT to match OR branch range")
	}
	if IsVersionAffected("semver", "unknown", "<2.0.0", "2.0.0") {
		t.Fatal("expected unknown version NOT to be marked affected")
	}
}
