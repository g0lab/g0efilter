package repo_test

import (
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// uploadsKeptForever counts the upload-artifact steps under node, and those that set no
// retention-days.
func uploadsKeptForever(node *yaml.Node) (int, int) {
	uploads, unbounded := 0, 0

	if node.Kind == yaml.MappingNode && strings.HasPrefix(inputValue(node, "uses"), "actions/upload-artifact@") {
		uploads++

		retention := ""

		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "with" {
				retention = inputValue(node.Content[i+1], "retention-days")
			}
		}

		if retention == "" {
			unbounded++
		}
	}

	for _, child := range node.Content {
		u, k := uploadsKeptForever(child)
		uploads, unbounded = uploads+u, unbounded+k
	}

	return uploads, unbounded
}

// Without retention-days an artifact stays for the repository's default, up to 90 days, and
// the images each run uploads would fill the storage quota; nothing else prunes them.
func TestEveryUploadedArtifactSaysHowLongItIsKept(t *testing.T) {
	t.Parallel()

	uploads := 0

	for _, name := range trackedFiles(t) {
		if ext := filepath.Ext(name); !strings.HasPrefix(name, ".github/") || (ext != ".yaml" && ext != ".yml") {
			continue
		}

		var root yaml.Node

		err := yaml.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", name))), &root)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		found, unbounded := uploadsKeptForever(&root)
		uploads += found

		if unbounded > 0 {
			t.Errorf("%s has %d upload-artifact steps without retention-days", name, unbounded)
		}
	}

	if uploads == 0 {
		t.Error("found no upload-artifact step, so this checks nothing")
	}
}
