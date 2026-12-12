"""Container registry definitions and repository path generation."""

load("@bazel_skylib//rules:common_settings.bzl", "BuildSettingInfo")

# Supported registry presets. Each entry maps a preset key to:
#   template: format string with {project}, {repo}, {owner}, {org}, {registry}, {image}
#   description: human-readable registry description
REGISTRIES = {
    "gar_us": {
        "template": "us-docker.pkg.dev/{gar_project}/{gar_repo}/{image}",
        "description": "Google Cloud Artifact Registry (US multi-region)",
    },
    "gar_eu": {
        "template": "europe-docker.pkg.dev/{gar_project}/{gar_repo}/{image}",
        "description": "Google Cloud Artifact Registry (EU multi-region)",
    },
    "ghcr": {
        "template": "ghcr.io/{ghcr_owner}/{image}",
        "description": "GitHub Container Registry",
    },
    "dockerhub": {
        "template": "index.docker.io/{dockerhub_org}/{image}",
        "description": "Docker Hub",
    },
    "local": {
        "template": "localhost:5000/{image}",
        "description": "Local container registry (e.g. registry:2)",
    },
    "custom": {
        "template": "{registry}/{image}",
        "description": "Custom registry prefix set via --//tools/oci:registry",
    },
}

def _oci_repository_file_impl(ctx):
    template = ctx.attr.template
    repo_url = template.format(
        gar_project = ctx.attr._gar_project[BuildSettingInfo].value,
        gar_repo = ctx.attr._gar_repo[BuildSettingInfo].value,
        ghcr_owner = ctx.attr._ghcr_owner[BuildSettingInfo].value,
        dockerhub_org = ctx.attr._dockerhub_org[BuildSettingInfo].value,
        registry = ctx.attr._registry[BuildSettingInfo].value,
        image = ctx.attr.image_name,
    )
    out = ctx.actions.declare_file(ctx.attr.name + ".txt")
    ctx.actions.write(output = out, content = repo_url + "\n")
    return [DefaultInfo(files = depset([out]))]

oci_repository_file = rule(
    implementation = _oci_repository_file_impl,
    attrs = {
        "image_name": attr.string(mandatory = True),
        "template": attr.string(mandatory = True),
        "_gar_project": attr.label(default = "//tools/oci:gar_project"),
        "_gar_repo": attr.label(default = "//tools/oci:gar_repo"),
        "_ghcr_owner": attr.label(default = "//tools/oci:ghcr_owner"),
        "_dockerhub_org": attr.label(default = "//tools/oci:dockerhub_org"),
        "_registry": attr.label(default = "//tools/oci:registry"),
    },
    doc = "Generates a repository_file for oci_push using configurable Bazel build flags.",
)
