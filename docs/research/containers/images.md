# Images, registries, Kubernetes, and what a person does with them

Date: 2026-12-25 (UTC). Research and proposal, no code of the product was changed. Work in progress: written part by part, so that nothing is lost.

Marks: **[M]** measured here today, **[R]** read in our code, **[C]** cited from the maker's documentation with address, **[A]** assumed.

## Measured on five public official images [M]

`linux/amd64`, read from Docker Hub by digest with 700 lines of own Go code and nothing outside of the standard library, one processor, `nice -n 15`, on a busy machine. Nothing was run, nothing was unpacked to disk as a tree. Rows: version data of 2026-12-25.

| Image | Base by its own statement | Layers | Packed / unpacked MB | Kept MB | Seconds | CPU s | Memory MB | Requests |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `python:3.13-alpine` | `alpine:3.25` | 4 | 17 / 48 | 0.7 | 1.7 | 0.4 | 22 | 10 |
| `nginx:stable` | `debian:trixie-slim` | 7 | 64 / 167 | 1.0 | 3.2 | 1.4 | 25 | 13 |
| `traefik:v3.6` | `alpine:3.24` | 4 | 55 / 194 | 0.5 | 2.9 | 1.3 | 21 | 10 |
| `node:22-bookworm-slim` | `debian:bookworm-slim` | 5 | 80 / 232 | 0.7 | 3.4 | 1.8 | 25 | 11 |
| `tomcat:10.1-jre21` | `eclipse-temurin:21-jre-resolute`, and that one `ubuntu:26.04` | 11 | 149 / 407 | 4.2 | 6.1 | 2.9 | 33 | 17 |

| Image | Exposed | With a fix, in base | With a fix, in own layers | Without a fix | What helps |
| --- | --- | --- | --- | --- | --- |
| `python:3.13-alpine` | 5 | 4 | 1 | 0 | Base is the newest one: wait for Alpine's image, or upgrade in the build |
| `nginx:stable` | 180 | 0 | 0 | 180 | Nothing can be done today: Debian has no fix |
| `traefik:v3.6` | 31 | 31 | 0 | 0 | Base has moved on: built on `alpine:3.24` of June, the tag is of November. Building again ends 12 of 31 |
| `node:22-bookworm-slim` | 72 | 0 | 0 | 72 | Nothing can be done today |
| `tomcat:10.1-jre21` | 98 | 42 | 3 | 53 | Base is the newest one, and it is the publisher's turn |
