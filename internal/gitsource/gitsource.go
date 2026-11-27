// Package gitsource fetches a git ref into the organization's source store
// (ADR 0017), so a build from a repository is a build from a tree like any
// other. Only allowed hosts are fetched from: the URL comes from an
// organization, and the builder must not become a way into the cluster.
package gitsource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/benjaminwood/bree-builder/internal/source"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/memory"
)

type Fetcher struct {
	// Hosts are the only hosts fetched from, such as github.com.
	Hosts []string
	// PlainHTTP allows http:// URLs (dev only).
	PlainHTTP bool
	Store     *source.Store
	Work      string
}

type Result struct {
	Tree   string `json:"tree"`
	Commit string `json:"commit"`
	// Ref is the full name the ref resolved to, such as refs/heads/main.
	Ref string `json:"ref"`
	// Environments are the names the commit's .bree/environments/ defines.
	Environments []string `json:"environments"`
}

// ErrNotFound is a repository or ref that doesn't exist, or that the token can't see.
var ErrNotFound = errors.New("not found")

// Credential is how a git provider takes a token over HTTP: Basic auth, with
// a username that varies by provider.
type Credential struct {
	Username string `json:"username"`
	Token    string `json:"token"`
}

// Fetch resolves ref (a branch or tag; empty is the default branch) in the
// repository at rawURL and stores its files. The credential, if any, is used
// for this fetch only.
func (f *Fetcher) Fetch(ctx context.Context, org, rawURL, ref string, cred *Credential) (Result, error) {
	if err := f.check(rawURL); err != nil {
		return Result{}, err
	}
	var auth transport.AuthMethod
	if cred != nil && cred.Token != "" {
		auth = &githttp.BasicAuth{Username: cred.Username, Password: cred.Token}
	}

	name, err := resolve(ctx, rawURL, ref, auth)
	if err != nil {
		return Result{}, err
	}
	dir, err := os.MkdirTemp(f.Work, "git-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir)
	repo, err := git.PlainCloneContext(ctx, dir, true, &git.CloneOptions{
		URL:           rawURL,
		Auth:          auth,
		ReferenceName: name,
		SingleBranch:  true,
		Depth:         1,
		Tags:          git.NoTags,
	})
	if err != nil {
		return Result{}, describe(err)
	}
	head, err := repo.Reference(name, true)
	if err != nil {
		return Result{}, err
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return Result{}, err
	}
	tree, err := commit.Tree()
	if err != nil {
		return Result{}, err
	}
	digest, err := f.store(org, tree)
	if err != nil {
		return Result{}, err
	}
	return Result{
		Tree:         digest,
		Commit:       head.Hash().String(),
		Ref:          name.String(),
		Environments: environments(tree),
	}, nil
}

func environments(root *object.Tree) []string {
	names := []string{}
	dir, err := root.Tree(".bree/environments")
	if err != nil {
		return names
	}
	for _, e := range dir.Entries {
		if name, ok := strings.CutSuffix(e.Name, ".yml"); ok && e.Mode.IsFile() && name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (f *Fetcher) check(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid repository URL: %w", err)
	}
	if u.User != nil {
		return errors.New("a repository URL can't carry credentials")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && f.PlainHTTP) {
		return fmt.Errorf("repository URLs use https, not %q", u.Scheme)
	}
	if !slices.Contains(f.Hosts, u.Hostname()) {
		return fmt.Errorf("the builder doesn't fetch from %s", u.Hostname())
	}
	return nil
}

func resolve(ctx context.Context, rawURL, ref string, auth transport.AuthMethod) (plumbing.ReferenceName, error) {
	remote := git.NewRemote(memory.NewStorage(), &config.RemoteConfig{Name: "origin", URLs: []string{rawURL}})
	refs, err := remote.ListContext(ctx, &git.ListOptions{Auth: auth})
	if err != nil {
		return "", describe(err)
	}
	byName := map[plumbing.ReferenceName]*plumbing.Reference{}
	for _, r := range refs {
		byName[r.Name()] = r
	}
	if ref == "" {
		head, ok := byName[plumbing.HEAD]
		if !ok || head.Type() != plumbing.SymbolicReference {
			return "", fmt.Errorf("the repository has no default branch: %w", ErrNotFound)
		}
		return head.Target(), nil
	}
	for _, name := range []plumbing.ReferenceName{plumbing.ReferenceName(ref), plumbing.NewBranchReferenceName(ref), plumbing.NewTagReferenceName(ref)} {
		if strings.HasPrefix(name.String(), "refs/") {
			if _, ok := byName[name]; ok {
				return name, nil
			}
		}
	}
	return "", fmt.Errorf("no branch or tag named %s: %w", ref, ErrNotFound)
}

func describe(err error) error {
	switch {
	case errors.Is(err, transport.ErrRepositoryNotFound), errors.Is(err, transport.ErrAuthenticationRequired), errors.Is(err, transport.ErrAuthorizationFailed):
		return fmt.Errorf("the repository wasn't found, or its token can't read it: %w", ErrNotFound)
	case errors.Is(err, transport.ErrEmptyRemoteRepository):
		return fmt.Errorf("the repository is empty: %w", ErrNotFound)
	}
	return err
}

// store puts the tree's files in the source store. Submodules are skipped.
func (f *Fetcher) store(org string, tree *object.Tree) (string, error) {
	var entries []source.Entry
	err := tree.Files().ForEach(func(file *object.File) error {
		var mode fs.FileMode
		switch file.Mode {
		case filemode.Regular, filemode.Deprecated:
			mode = 0o644
		case filemode.Executable:
			mode = 0o755
		case filemode.Symlink:
			mode = fs.ModeSymlink | 0o777
		default:
			return nil
		}
		r, err := file.Reader()
		if err != nil {
			return err
		}
		defer r.Close()
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		hash := hex.EncodeToString(sum[:])
		if err := f.Store.PutBlob(org, hash, bytes.NewReader(data)); err != nil {
			return err
		}
		entries = append(entries, source.Entry{Path: file.Name, Mode: mode, Hash: hash, Size: int64(len(data))})
		return nil
	})
	if err != nil {
		return "", err
	}
	return f.Store.PutTree(org, entries)
}
