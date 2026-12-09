#!/usr/bin/env python3
"""Write a byte-for-byte reproducible archive of a staged release directory.

Usage: scripts/package-archive.py --format tar.gz|zip --directory DIR
                                  --epoch SECONDS --output FILE

The tar.gz and zip writers here fix everything a normal tar or zip command takes
from the file system or the clock: entry order, modification times, owner ids and
permissions. Two runs over the same staged files therefore write the same bytes,
which is what makes the release archives comparable across builds.
"""

import argparse
import gzip
import io
import os
import tarfile
import time
import zipfile

# The zip format cannot store a timestamp before 1980.
ZIP_EPOCH = 315532800


def walk(directory):
    entries = []
    for base, dirs, names in os.walk(directory):
        dirs.sort()
        for name in sorted(dirs):
            entries.append(os.path.join(base, name))
        for name in sorted(names):
            entries.append(os.path.join(base, name))
    entries.sort(key=lambda path: os.path.relpath(path, directory))
    return entries


def file_mode(path):
    return 0o755 if os.stat(path).st_mode & 0o111 else 0o644


def write_tar_gz(directory, epoch, output):
    root = os.path.basename(os.path.normpath(directory))
    with open(output, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as archive:
                info = tarfile.TarInfo(root)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.mtime = epoch
                archive.addfile(info)
                for path in walk(directory):
                    relative = os.path.relpath(path, directory).replace(os.sep, "/")
                    info = tarfile.TarInfo(root + "/" + relative)
                    info.mtime = epoch
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    if os.path.isdir(path):
                        info.type = tarfile.DIRTYPE
                        info.mode = 0o755
                        archive.addfile(info)
                    else:
                        info.type = tarfile.REGTYPE
                        info.mode = file_mode(path)
                        info.size = os.path.getsize(path)
                        with open(path, "rb") as handle:
                            archive.addfile(info, handle)


def zip_timestamp(epoch):
    moment = time.gmtime(max(epoch, ZIP_EPOCH))
    return (moment.tm_year, moment.tm_mon, moment.tm_mday, moment.tm_hour, moment.tm_min, moment.tm_sec)


def write_zip(directory, epoch, output):
    root = os.path.basename(os.path.normpath(directory))
    date_time = zip_timestamp(epoch)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in walk(directory):
            relative = os.path.relpath(path, directory).replace(os.sep, "/")
            if os.path.isdir(path):
                entry = zipfile.ZipInfo(root + "/" + relative + "/", date_time)
                entry.external_attr = (0o755 << 16) | 0x10
            else:
                entry = zipfile.ZipInfo(root + "/" + relative, date_time)
                mode = file_mode(path)
                entry.external_attr = mode << 16
                with open(path, "rb") as handle:
                    archive.writestr(entry, handle.read())
                continue
            entry.create_system = 3
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, b"")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=["tar.gz", "zip"], required=True)
    parser.add_argument("--directory", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    if not os.path.isdir(args.directory):
        raise SystemExit(f"not a directory: {args.directory}")
    if args.format == "tar.gz":
        write_tar_gz(args.directory, args.epoch, args.output)
    else:
        write_zip(args.directory, args.epoch, args.output)
    print(f"wrote {args.output} ({os.path.getsize(args.output)} bytes)")


if __name__ == "__main__":
    main()
