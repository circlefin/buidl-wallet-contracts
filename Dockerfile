# Security fix (audit): the base image previously had no tag, which
# implicitly pulls the floating `:latest` tag and makes builds
# non-reproducible and vulnerable to silent upstream changes. Pin to the
# explicit `stable` tag; for full immutability, pin a sha256 digest instead.
FROM ghcr.io/foundry-rs/foundry:stable

# Copy our source code into the container
WORKDIR /app
COPY . .

# Remove any local cache to build from a clean base
RUN rm -rf cache_forge
RUN rm -rf out

# Build the source code
EXPOSE 8545
RUN forge build
