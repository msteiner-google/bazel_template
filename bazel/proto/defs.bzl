"""Helper macros for consuming generated Protobuf JS/TS code under //ts/..."""

load("@aspect_bazel_lib//lib:copy_to_directory.bzl", "copy_to_directory")
load("@aspect_rules_js//js:defs.bzl", "js_info_files", "js_library")

def ts_proto_bundle(
        name,
        proto,
        out,
        root_paths = [],
        runtime = "//ts:node_modules/@bufbuild/protobuf",
        visibility = None):
    """Copies generated _pb.js and _pb.d.ts files into a package under //ts/...

    Node ESM and tsc resolve `@bufbuild/protobuf` by walking up parent
    directories from the generated file, so placing generated proto files
    under //ts/... guarantees clean module resolution alongside ts/node_modules.
    """
    outputs_name = name + "_outputs"
    files_name = name + "_files"

    js_info_files(
        name = outputs_name,
        srcs = [proto],
        include_transitive_sources = True,
        include_transitive_types = True,
    )

    copy_to_directory(
        name = files_name,
        srcs = [":" + outputs_name],
        out = out,
        include_external_repositories = [],
        root_paths = root_paths,
    )

    js_library(
        name = name,
        srcs = [":" + files_name],
        deps = [runtime],
        visibility = visibility,
    )
