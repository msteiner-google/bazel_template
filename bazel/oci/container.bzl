"""Reusable OCI container image + multi-registry push macros."""

load("@aspect_bazel_lib//lib:expand_template.bzl", "expand_template")
load("@rules_multirun//:defs.bzl", "command", "multirun")
load("@rules_oci//oci:defs.bzl", "oci_image", "oci_load", "oci_push")
load("//bazel/oci:registries.bzl", "REGISTRIES", "oci_repository_file")

def oci_service_image(
        name,
        image_name,
        base,
        tars = [],
        entrypoint = None,
        cmd = None,
        env = None,
        exposed_ports = None,
        workdir = None,
        user = None,
        registries = None,
        push_all_registries = None,
        visibility = ["//visibility:public"]):
    """Builds an OCI image, a local loader/tarball, and multi-registry push targets.

    Generated targets:
      :<name>                  - oci_image layout
      :load                    - oci_load into local Docker/Podman daemon
      :<name>.tar              - Docker-format tarball loadable via `docker/podman load -i`
      :push                    - oci_push using --//bazel/oci:registry (or `-- --repository ...`)
      :push_<registry_key>     - oci_push for each configured registry (gar_us, gar_eu, ghcr, dockerhub, local)
      :push_all                - multirun pushing to `push_all_registries` in sequence
    """
    active_registries = registries if registries != None else [
        "gar_us",
        "gar_eu",
        "ghcr",
        "dockerhub",
        "local",
    ]
    multi_registries = push_all_registries if push_all_registries != None else [
        "gar_us",
        "ghcr",
    ]

    oci_image(
        name = name,
        base = base,
        tars = tars,
        entrypoint = entrypoint,
        cmd = cmd,
        env = env,
        exposed_ports = exposed_ports,
        workdir = workdir,
        user = user,
        visibility = visibility,
    )

    # Stamped tags: defaults to "latest", or uses --embed_label under --config=stamp.
    tags_target = name + "_tags"
    expand_template(
        name = tags_target,
        out = name + ".tags.txt",
        template = ["latest"],
        stamp_substitutions = {
            "latest": "{{BUILD_EMBED_LABEL}}",
        },
    )

    # Load into local Docker / Podman daemon: `bazel run //pkg:load`
    oci_load(
        name = "load",
        image = ":" + name,
        repo_tags = ["bazel-template/{}:latest".format(image_name)],
        visibility = visibility,
    )

    # Export Docker-format tarball: `bazel build //pkg:image.tar`
    native.filegroup(
        name = name + ".tar",
        srcs = [":load"],
        output_group = "tarball",
        visibility = visibility,
    )

    # Generic push target (uses --//bazel/oci:registry or runtime `-- --repository <url>`)
    custom_repo_file = name + "_repo_custom"
    oci_repository_file(
        name = custom_repo_file,
        image_name = image_name,
        template = REGISTRIES["custom"]["template"],
    )
    oci_push(
        name = "push",
        image = ":" + name,
        repository_file = ":" + custom_repo_file,
        remote_tags = ":" + tags_target,
        visibility = visibility,
    )

    # Per-registry push targets
    for reg_key in active_registries:
        if reg_key not in REGISTRIES:
            fail("Unknown registry preset '{}'. Valid keys: {}".format(reg_key, REGISTRIES.keys()))
        repo_file_target = "{}_repo_{}".format(name, reg_key)
        oci_repository_file(
            name = repo_file_target,
            image_name = image_name,
            template = REGISTRIES[reg_key]["template"],
        )
        oci_push(
            name = "push_" + reg_key,
            image = ":" + name,
            repository_file = ":" + repo_file_target,
            remote_tags = ":" + tags_target,
            visibility = visibility,
        )

    # Multi-registry fan-out push target
    multirun_cmds = []
    for reg_key in multi_registries:
        cmd_name = "{}_push_cmd_{}".format(name, reg_key)
        command(
            name = cmd_name,
            command = ":push_" + reg_key,
        )
        multirun_cmds.append(":" + cmd_name)

    multirun(
        name = "push_all",
        commands = multirun_cmds,
        visibility = visibility,
    )
