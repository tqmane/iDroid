#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# The two upstream sources the GPU path is built from, each at the commit this tree was
# made against, with this tree's changes on top (gpu/patches):
#   reims-vgpu    the host library (Metal's commands carried out on Vulkan), the guest's
#                 Metal bundle and the wire between them
#   metal2vulkan  the library's Vulkan runtime
#
#   scripts/gpu-sources.sh        clones what is missing into work/src and applies the patches;
#                                 says of a working copy that is there whether it matches them
#   scripts/gpu-sources.sh save   writes the working copies' changes back to gpu/patches (work
#                                 on the sources there, then save and commit the patches)
# IDROID_GPU_SRC names another directory than work/src.
set -eu
. "$(dirname "$0")/../gpu/env.sh"
SOURCES="reims-vgpu https://github.com/steelbrain/reims-vgpu abc5591f05303feed659d4236edfdef15c03aec7
metal2vulkan https://github.com/steelbrain/metal2vulkan ea3ae5c095719234b213ec521b67e16b5dffc6d5"
status=0
# A diff without what follows a hunk's line numbers: the name of the function it is in, which
# depends on the git that wrote it (its attributes and diff drivers), not on the change.
hunks() { sed 's/^\(@@ -[0-9,]* +[0-9,]* @@\).*/\1/'; }
while read -r name url rev; do
    dir=$GPU_SRC/$name
    patch=$REPO/gpu/patches/$name.patch
    if [ "${1:-}" = save ]; then
        # New files count once git knows of them (intent to add). Whole object names, so
        # the patch reads the same from any clone.
        git -C "$dir" add -N .
        git -C "$dir" diff --full-index > "$patch"
        echo "$name: $(grep -c '^diff --git' "$patch") files' changes saved to gpu/patches/$name.patch"
        continue
    fi
    if [ ! -d "$dir/.git" ]; then
        mkdir -p "$dir"
        git -C "$dir" init -q
        git -C "$dir" remote add origin "$url"
        git -C "$dir" fetch -q --depth 1 origin "$rev"
        git -C "$dir" checkout -q --detach FETCH_HEAD
        git -C "$dir" apply --intent-to-add --whitespace=nowarn "$patch"
        echo "$name: $rev with gpu/patches/$name.patch, in $dir"
        continue
    fi
    if [ "$(git -C "$dir" rev-parse HEAD)" != "$rev" ]; then
        echo "$name: $dir is at $(git -C "$dir" rev-parse --short HEAD), the patch is against ${rev:0:7}"
        status=1
    elif cmp -s <(git -C "$dir" diff --full-index | hunks) <(hunks < "$patch"); then
        echo "$name: matches gpu/patches/$name.patch"
    else
        echo "$name: $dir differs from gpu/patches/$name.patch (gpu-sources.sh save writes its changes there)"
        status=1
    fi
done <<< "$SOURCES"
exit $status
