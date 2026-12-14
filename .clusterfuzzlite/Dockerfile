# ClusterFuzzLite builds the fuzz targets in this image. Pinned by digest:
# the v1 tag of 2026-10-12.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:7b4e08f06ddb4aa715002abe8c24253d6304b52536ac027cd245134fafb44d37
COPY . $SRC/aegis-v2
WORKDIR $SRC/aegis-v2
COPY .clusterfuzzlite/build.sh $SRC/
