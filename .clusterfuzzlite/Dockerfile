# ClusterFuzzLite builds the fuzz targets in this image. Pinned by digest:
# the v1 tag of 2026-10-12.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:17f59091d55149f9559d853fcb2135315310a9069f1f2ca40516f4bc8c05eeb0
COPY . $SRC/aegis-v2
WORKDIR $SRC/aegis-v2
COPY .clusterfuzzlite/build.sh $SRC/
