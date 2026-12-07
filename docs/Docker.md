# Docker images

No official image is published. Two Dockerfiles build sccache from the current
checkout:

| Variant | File                      | Base                          |
| ------- | ------------------------- | ----------------------------- |
| Alpine  | `docker/Dockerfile`       | `rust:alpine`, musl           |
| Debian  | `docker/Dockerfile.glibc` | `debian:bookworm-slim`, glibc |
| Ubuntu  | `docker/Dockerfile.glibc` | `ubuntu:24.04`, glibc         |

Debian and Ubuntu share one file. Select the base with `--build-arg
BASE_IMAGE=...`; the default is Debian. Any `apt` based image with a glibc
works, but only the two above are tested in CI.

Each file has two final targets:

- the default target holds `/bin/sccache` and a cargo config that sets it as
  `rustc-wrapper`. Use it to copy the binary into other images. On Alpine it is
  `scratch`. On Debian and Ubuntu it is the slim base image, because a glibc
  binary needs the dynamic loader.
- `pipeline` is an image with sccache on `PATH` and `RUSTC_WRAPPER` set, for CI
  jobs that run commands inside the image.

## Build

```sh
docker build -f docker/Dockerfile -t sccache:alpine .
docker build -f docker/Dockerfile.glibc -t sccache:debian .
docker build -f docker/Dockerfile.glibc --build-arg BASE_IMAGE=ubuntu:24.04 -t sccache:ubuntu .
docker build -f docker/Dockerfile.glibc -t sccache:pipeline --target=pipeline .
```

Check the result:

```sh
docker run --rm sccache:debian --version
```

## Use in an existing Dockerfile

Copy the binary into the image that runs the build:

```dockerfile
COPY --from=sccache:alpine /bin/sccache /usr/local/bin/sccache
ENV RUSTC_WRAPPER=/usr/local/bin/sccache
RUN ./configure && make && make install
```

Pick the variant by libc:

- The Alpine binary is built for musl, which Rust links statically by default,
  so it runs on glibc images too.
- The Debian and Ubuntu binaries are dynamically linked against the glibc of
  their base (2.36 on Debian bookworm, 2.39 on Ubuntu 24.04). They run on images
  with the same or a newer glibc, not on musl images. Default features link no
  system TLS library (TLS uses rustls).

For C and C++ builds, set `CC="sccache cc"` or use the CMake launcher
variables described in the README.

## Cache storage

The cache does not persist unless you configure a storage backend, see the
README and the per-backend pages in this directory. For the local disk
backend, mount a volume at the default cache location. In the image, `HOME` is
`/root`, so the default is `/root/.cache/sccache`:

```sh
docker run --rm -v "$HOME/.cache/sccache:/root/.cache/sccache" sccache:pipeline sccache --show-stats
```

The `pipeline` entrypoint runs its arguments as a command when the first
argument is an executable, and passes them to `sccache` otherwise.
