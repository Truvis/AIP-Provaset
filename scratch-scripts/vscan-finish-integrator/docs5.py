def sub(path, pairs):
    text = open(path).read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:100])
        text = text.replace(old, new)
    open(path, "w").write(text)
sub("pipeline/README.md", [
("""To try unreviewed detections in your own lab:

```sh
vforge keygen --out .dev-keys --key-id dev-lab
vforge release --key-file .dev-keys/dev-lab.private.json --allow-unreviewed --vscan-bin bin/vscan
```
""", """To try unreviewed detections in your own lab, sign a copy. `make content-release-dev` does this:

```sh
mkdir -p dist/content && cp -R content/detections dist/content/
vforge keygen --out .dev-keys --key-id dev-lab
vforge release --content dist/content --key-file .dev-keys/dev-lab.private.json --allow-unreviewed --vscan-bin bin/vscan
```

`dist/` is ignored by git, so an index signed with a throwaway key cannot be committed by accident.
"""),
])
sub(".gitignore", [("lab/.out/\n", "lab/.out/\n\n# Reports copied out of a container. They describe real hosts.\n/reports/\n")])
