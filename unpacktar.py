import fnmatch
import json
import sys
import tarfile
from pathlib import Path, PurePosixPath


def source_filter(member, target):
    try:
        return tarfile.data_filter(member, target)
    except (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError):
        return None


def wanted(member, selection, basenames, prep_inputs, patch_paths):
    parts = PurePosixPath(member.name).parts
    relative = PurePosixPath(*parts[1:]).as_posix() if len(parts) > 1 else member.name
    name = Path(member.name).name
    return (name in basenames
            or name.endswith('.pc.in')
            or name.endswith('.pom')
            or name.endswith('requirements.txt')
            or name.startswith('requirements') and name.endswith('.txt')
            or (selection['go_imports'] and name.endswith('.go'))
            or relative in patch_paths
            or any(fnmatch.fnmatchcase(relative, item) for item in prep_inputs))


def main():
    request = json.load(sys.stdin)
    archive = request['archive']
    unpack = Path(request['unpack'])
    selection = request['selection']
    if selection is None:
        with tarfile.open(archive, mode='r:*') as stream:
            stream.extractall(unpack, filter=source_filter)
        return
    basenames = set(selection['basenames'])
    prep_inputs = set(selection['prep_inputs'])
    patch_paths = set(selection['patch_paths'])
    with tarfile.open(archive, mode='r|*') as stream:
        for member in stream:
            if wanted(member, selection, basenames, prep_inputs, patch_paths):
                stream.extract(member, unpack, filter=source_filter)


main()
