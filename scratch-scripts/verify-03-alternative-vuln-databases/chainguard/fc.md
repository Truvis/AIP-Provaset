# Foundational Concepts

## What is Wolfi?

Wolfi is a modern, open source Linux distribution that's optimized for producing secure, minimal container images. It doesn't include a kernel; it's comprised solely of software packages meant to run on Linux systems. A broader overview on Wolfi is available at https://edu.chainguard.dev/open-source/wolfi/overview/.

In short, Wolfi can be thought of as a collection of installable packages for Linux.

## Packaging format

Wolfi uses the [APK specification](https://wiki.alpinelinux.org/wiki/Apk_spec), which means each package is made available as a `.apk` file, and APK installation is performed by the `apk` tool or a spec-compliant library like [go-apk](https://github.com/chainguard-dev/go-apk).

Importantly for scanners, this also means a record of all installed distro packages is available on a given filesystem at `/usr/lib/apk/db/installed` (note that previously this file was at `/lib/apk/db/installed`, which is now a symlink pointing to the new location).

## Image Layers

Chainguard Images are built using [apko](https://github.com/chainguard-dev/apko) and take advantage of OCI image layers in order to minimize storage and transfer sizes. Each layer is a tarball of installed APK packages, and layers are stacked on top of each other to form a complete filesystem.

Individual layers are insufficient in order to properly evaluate vulnerabilities in an image. By design, Chainguard images must be scanned as a whole, rather than layer-by-layer. This is because the final APK database (`/usr/lib/apk/db/installed`) is only present in the final layer. Scanners must read the APK installed database in order to determine which packages own specific files on the final filesystem.

## Chainguard enterprise packages

Chainguard also provides additional packages that are very similar to Wolfi packages, built with the same tooling, and packaged using APK, but that are not publicly available.

## What is Chainguard Images?

[Chainguard Images](https://www.chainguard.dev/chainguard-images) is a Chainguard product. It's a collection of both [open source](https://github.com/chainguard-images/images) and private container images, served from [Chainguard's registry](https://edu.chainguard.dev/chainguard/chainguard-images/registry/overview).

When Chainguard builds these images, we draw from both the publicly available Wolfi packages and our private enterprise packages, depending on what's needed in the image. Chainguard's public images never include private enterprise packages, but Chainguard's private images almost always include packages from Wolfi.

You can browse these container images interactively at https://console.enforce.dev/images/catalog?filter=all (the authentication prompt accepts everyone).

## Security data

Chainguard continuously publishes data about software vulnerabilities for Wolfi and our enterprise packages. Here's how it works.

### Chainguard advisory data

Chainguard staff members carefully review potential vulnerabilities in our public and private packages. This analysis is captured as **advisory data**, which serves as the _source of truth_ for all vulnerability investigations and conclusions.

In its raw form, advisory data is stored as YAML and version-controlled using git. We operate on the data using [wolfictl](https://github.com/wolfi-dev/wolfictl). The [Wolfi advisory data repository](https://github.com/wolfi-dev/advisories) is public, while the repository for Chainguard's enterprise packages is not public.

We can use advisory data to produce different kinds of downstream data. The primary downstream use of this data is our security feeds, intended for consumption by vulnerability scanners.

### Security feeds

#### OSV feed (Recommended)

**✅ RECOMMENDED**: New scanner integrations must use the OSV feed. If you're unfamiliar with the OSV format, check out https://ossf.github.io/osv-schema/.

The OSV feed provides several advantages over the secdb. While the secdb uses a format unique to the Alpine community, OSV has grown into a standard used by numerous software ecosystems. On top of that, the OSV format also allows data providers (like Chainguard) to express more detail about each vulnerability and its impact on their provided software artifacts (APKs, in our case).

Chainguard provides a **single OSV feed** that includes security data for both Wolfi and Chainguard's private package repositories, unlike how there are _two secdbs_, for "Wolfi" and "Chainguard" respectively.

For new integrations, the v2 or v3 OSV feeds are preferred due to the enriched component data. Vendors should choose whichever data format is best aligned with their product.

##### v3 feed

The **[v3 feed](./osv_v3_feed.md)** rolled out on June 17, 2026. The data is identical to the v2 feed, however each advisory is stored in its own OSV file.

The v3 feed index is located at [`https://advisories.cgr.dev/chainguard/v3/osv/all.json`](https://advisories.cgr.dev/chainguard/v3/osv/all.json). For the full specification, see [OSV v3 Feed Specification](./osv_v3_feed.md).

The v3 feed is served from the new `advisories.cgr.dev` domain, Chainguard's dedicated domain for security advisory feeds. The legacy `packages.cgr.dev` domain used by the original v1 feed will eventually be deprecated.

##### v2 feed

The **[v2 feed](./osv_v2_feed.md)** rolled out on April 10, 2026. It extends the OSV schema with per-component vulnerability data, per-architecture affected entries, severity scores, and upstream references. The v2 feed also publishes all advisory statuses (including detections and pending upstream fixes), not just resolved advisories. The v2 feed collects all advisories for a given upstream alias into a single OSV file.

The v2 feed index is located at [`https://advisories.cgr.dev/chainguard/v2/osv/all.json`](https://advisories.cgr.dev/chainguard/v2/osv/all.json). For the full specification, see [OSV v2 Feed Specification](./osv_v2_feed.md).

The v2 feed is served from the new `advisories.cgr.dev` domain, Chainguard's dedicated domain for security advisory feeds. The legacy `packages.cgr.dev` domain used by the original v1 feed will eventually be deprecated.


##### Original feed

The original Chainguard OSV feed remains available at [`https://packages.cgr.dev/chainguard/osv/all.json`](https://packages.cgr.dev/chainguard/osv/all.json). Each individual advisory is represented as its own file, where the advisory ID (prefixed with `CGA-`) replaces the "all" in the URL above. For example, the advisory CGA-2226-2498-2frm is located at [`https://packages.cgr.dev/chainguard/osv/CGA-2226-2498-2frm.json`](https://packages.cgr.dev/chainguard/osv/CGA-2226-2498-2frm.json).

The original feed will eventually be archived. See [Differences from the original feed](./osv_v2_feed.md#differences-from-the-original-feed) for a detailed comparison.

This OSV feed is licensed under [Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0)](https://creativecommons.org/licenses/by-nc-nd/4.0/?ref=chooser-v1), provided, however, the Chainguard License for Commercial Scanners shall apply to Commercial Scanners available at https://www.chainguard.dev/legal/chainguard-license-for-commercial-scanners, as such terms are defined therein.

#### The secdb (Deprecated)

**⚠️ DEPRECATED**: The secdb format is deprecated for new scanner integrations. Use the [OSV feed](#osv-feed-recommended) instead, which provides richer vulnerability data and follows industry standards.

A secdb is a JSON file that uses the same schema as the Alpine distro's security feeds.

Chainguard produces two secdbs: one for Wolfi, and one for all Chainguard packages (including private enterprise packages).

The "Wolfi secdb" is located at `https://packages.wolfi.dev/os/security.json`.

The "Chainguard secdb" is located at `https://packages.cgr.dev/chainguard/security.json`.

The Wolfi secdb and Chainguard secdb are each licensed under [Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0)](https://creativecommons.org/licenses/by-nc-nd/4.0/?ref=chooser-v1), provided, however, the Chainguard License for Commercial Scanners shall apply to Commercial Scanners available at https://www.chainguard.dev/legal/chainguard-license-for-commercial-scanners, as such terms are defined therein.

##### Interpreting secdb data

The secdb JSON document has a number of properties. The important property for scanners to examine is `packages`. This is an array of package objects, where each object has a `name` string property and a `secfixes` object property.

The `name` value refers to the name of an APK origin package (e.g. from Wolfi) as recorded in the APK installation database.

The `secfixes` value maps **published versions** of that APK package to **arrays of IDs of vulnerabilities** that have been fixed as of the given package version.

For example, here's an excerpt of the Wolfi secdb:

```jsonc
{
  "apkurl": "{{urlprefix}}/{{reponame}}/{{arch}}/{{pkg.name}}-{{pkg.ver}}.apk",
  "archs": [
    "x86_64",
    "aarch64"
  ],
  "reponame": "os",
  "urlprefix": "https://packages.wolfi.dev",
  "packages": [
    {
      "pkg": {
        "name": "apko",
        "secfixes": {
          "0.7.3-r1": [
            "CVE-2023-28840",
            "CVE-2023-28841",
            "CVE-2023-28842"
          ],
          "0.8.0-r1": [
            "CVE-2023-30551"
          ]
        }
      }
    },
    // ...
```

From this data, we can see that the Wolfi package named `apko`, in its version `0.7.3-r1`, resolved three CVEs: `CVE-2023-28840`, `CVE-2023-28841`, and `CVE-2023-28842`.

#### Update frequency

Both Chainguard's secdbs and the OSV feed are updated frequently, as soon as new data is available in our central advisory data store. This means that both data feed mechanisms usually receive updates several times a day.

---

Next up: [Scanning Implementation](./scanning_implementation.md)
