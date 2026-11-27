package images

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const org = "01a21950-1316-725b-8c44-feca8da3d291"

func TestCopiesThePlatformsImageIntoTheOrganizationsRepository(t *testing.T) {
	src := httptest.NewServer(registry.New())
	defer src.Close()
	dst := httptest.NewServer(registry.New())
	defer dst.Close()
	srcHost, dstHost := strings.TrimPrefix(src.URL, "http://"), strings.TrimPrefix(dst.URL, "http://")
	srcRepo := strings.ReplaceAll(srcHost, ":", "-")

	amd, _ := random.Image(64, 2)
	arm, _ := random.Image(64, 2)
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	tag, _ := name.NewTag(srcHost + "/library/postgres:17")
	if err := remote.WriteIndex(tag, index); err != nil {
		t.Fatal(err)
	}
	indexDigest, _ := index.Digest()
	amdDigest, _ := amd.Digest()

	c := &Copier{Push: dstHost, Pull: "registry.test", Insecure: true, Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}
	pull, cached, err := c.Copy(context.Background(), org, srcHost+"/library/postgres@"+indexDigest.String())
	if err != nil {
		t.Fatal(err)
	}
	want := "registry.test/orgs/" + org + "/images/" + srcRepo + "/library/postgres@" + amdDigest.String()
	if pull != want || cached {
		t.Fatalf("pull %q cached %v, want %q", pull, cached, want)
	}
	ref, err := name.ParseReference(dstHost + "/orgs/" + org + "/images/" + srcRepo + "/library/postgres@" + amdDigest.String())
	if err != nil {
		t.Fatal(err)
	}
	copied, err := remote.Image(ref)
	if err != nil {
		t.Fatalf("the copy isn't in the organization's repository: %v", err)
	}
	if d, _ := copied.Digest(); d != amdDigest {
		t.Fatalf("copied %s, want the amd64 image %s", d, amdDigest)
	}

	if _, cached, err := c.Copy(context.Background(), org, srcHost+"/library/postgres@"+indexDigest.String()); err != nil || !cached {
		t.Fatalf("a second copy: cached %v, err %v", cached, err)
	}
	if _, _, err := c.Copy(context.Background(), org, srcHost+"/library/postgres:17"); err == nil {
		t.Fatal("an image not pinned by digest was copied")
	}
}
