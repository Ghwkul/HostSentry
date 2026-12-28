package main

import (
	"testing"
)

func TestParseSyftJSON(t *testing.T) {
	sample := `{
		"descriptor": {"name": "syft", "version": "1.18.1"},
		"artifacts": [
			{
				"name": "lodash",
				"version": "4.17.20",
				"type": "npm",
				"language": "javascript",
				"purl": "pkg:npm/lodash@4.17.20",
				"foundBy": "javascript-lock-cataloger",
				"locations": [{"path": "/opt/app/package-lock.json"}],
				"licenses": [{"value": "MIT"}],
				"cpes": ["cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"]
			},
			{
				"name": "@angular/core",
				"version": "18.2.4",
				"type": "npm",
				"language": "javascript",
				"purl": "pkg:npm/%40angular/core@18.2.4",
				"foundBy": "javascript-lock-cataloger",
				"locations": [{"path": "/opt/web/package-lock.json"}]
			},
			{
				"name": "log4j-core",
				"version": "2.14.1",
				"type": "java-archive",
				"language": "java",
				"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
				"foundBy": "java-archive-cataloger",
				"locations": [{"path": "/opt/api/app.jar"}]
			},
			{
				"name": "openssl",
				"version": "3.3.2-r0",
				"type": "apk",
				"purl": "pkg:apk/alpine/openssl@3.3.2-r0?arch=x86_64",
				"foundBy": "apk-db-cataloger",
				"locations": [{"path": "/lib/apk/db/installed"}]
			},
			{
				"name": "Newtonsoft.Json",
				"version": "13.0.1",
				"type": "dotnet",
				"purl": "pkg:nuget/Newtonsoft.Json@13.0.1",
				"foundBy": "dotnet-deps-binary-cataloger",
				"locations": [{"path": "/app/MyApi.deps.json"}]
			}
		]
	}`

	items, err := ParseSyftJSON([]byte(sample), 100)
	if err != nil {
		t.Fatalf("ParseSyftJSON failed: %v", err)
	}
	if len(items) != 5 {
		t.Fatalf("expected 5 parsed artifacts, got %d", len(items))
	}

	if items[0].Ecosystem != "npm" || items[0].PURLBase != "pkg:npm/lodash" {
		t.Fatalf("unexpected lodash normalization: %+v", items[0])
	}
	if items[0].CollectorScope != "sbom" || items[0].Confidence != "exact" {
		t.Fatalf("unexpected scope/confidence: %+v", items[0])
	}
	if items[1].PURLBase != "pkg:npm/%40angular/core" {
		t.Fatalf("expected scoped angular purl preserved, got %q", items[1].PURLBase)
	}
	if items[2].Ecosystem != "maven" || items[2].InstallPath != "/opt/api/app.jar" {
		t.Fatalf("unexpected java artifact: %+v", items[2])
	}
	if items[3].Ecosystem != "apk" || items[3].PURLBase != "pkg:apk/alpine/openssl" {
		t.Fatalf("expected query string stripped from apk purl, got %q", items[3].PURLBase)
	}
	if items[4].Ecosystem != "nuget" || items[4].Name != "Newtonsoft.Json" {
		t.Fatalf("unexpected dotnet artifact: %+v", items[4])
	}
}
