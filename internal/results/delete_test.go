package results

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeRegistry struct {
	tags         map[string]string
	manifests    map[string]string
	refuseTagged bool
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/" {
		return
	}
	_, ref, ok := strings.Cut(r.URL.Path, "/manifests/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	digest := ref
	if d, isTag := f.tags[ref]; isTag {
		digest = d
	}
	body, found := f.manifests[digest]
	if !found {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		return
	}
	if ref != digest {
		delete(f.tags, ref)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	for tag, d := range f.tags {
		if d != digest {
			continue
		}
		if f.refuseTagged {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"errors":[{"code":"GOOGLE_MANIFEST_DANGLING_TAG","message":"Manifest is still referenced by one or more tags"}]}`)
			return
		}
		delete(f.tags, tag)
	}
	delete(f.manifests, digest)
	w.WriteHeader(http.StatusAccepted)
}

func TestDelete(t *testing.T) {
	for _, tc := range []struct {
		name         string
		refuseTagged bool
		tagsAfterOne int
	}{
		{"a registry that deletes a manifest with its tags", false, 0},
		{"a registry that refuses while a tag is left", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("{}")))
			f := &fakeRegistry{
				tags: map[string]string{"one": digest, "two": digest}, manifests: map[string]string{digest: "{}"},
				refuseTagged: tc.refuseTagged,
			}
			srv := httptest.NewServer(f)
			defer srv.Close()
			s := &Store{Prefix: strings.TrimPrefix(srv.URL, "http://") + "/orgs", Insecure: true}
			if err := s.Delete(context.Background(), "acme", "one"); err != nil {
				t.Fatal(err)
			}
			if _, there := f.tags["one"]; there || len(f.tags) != tc.tagsAfterOne {
				t.Fatalf("tags left after the first delete: %v", f.tags)
			}
			if err := s.Delete(context.Background(), "acme", "two"); err != nil {
				t.Fatal(err)
			}
			if len(f.tags) != 0 || len(f.manifests) != 0 {
				t.Fatalf("left over: tags %v, manifests %v", f.tags, f.manifests)
			}
		})
	}
}
