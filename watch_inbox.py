"""Opt-in local polling for a single dedicated evidence inbox (Linux/macOS)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time

import vault

FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}")


def stamp(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def emit(status, **bits):
    print(json.dumps({"status":status,**bits},sort_keys=True),flush=True)


def safe_directory(path):
    absolute = Path(os.path.abspath(path))
    if ".." in path.parts or not absolute.is_dir() or absolute.resolve()!=absolute:
        raise ValueError("use an existing real directory without symlink components")
    return absolute


def open_stable(root_fd,name,saved,max_bytes):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root_fd)
    with os.fdopen(fd,"rb") as source:
        pre=os.fstat(source.fileno())
        if not stat.S_ISREG(pre.st_mode) or pre.st_nlink != 1 or stamp(pre)!=saved:
            return None
        limit=min(max_bytes,pre.st_size)+1
        data=source.read(limit)
        post=os.fstat(source.fileno())
        current=os.stat(name,dir_fd=root_fd,follow_symlinks=False)
        if len(data)!=pre.st_size or stamp(pre)!=stamp(post) or stamp(post)!=stamp(current):
            return None
        return data


def commit(root, case, actor, name, data):
    digest=vault.checksum(data)
    # Keep path in a domain-separated key without placing raw filenames in custody IDs.
    prefix=hashlib.sha256(("watch-inbox-v1:"+name).encode()).hexdigest()[:20]
    identifier=f"watch-{prefix}-{digest[:34]}"
    with vault.single_writer(root):
        journal=root/"custody.jsonl"
        rows,known=vault.read_log(journal)
        already=known.get((case,identifier))
        if already:
            if already["digest"]!=digest:
                raise ValueError("watch evidence ID conflicts with another digest")
            return "unchanged",identifier,digest,None
        folder=root/"objects"
        target=folder/digest
        if target.exists() or target.is_symlink():
            if vault.file_digest(vault.source_path(folder,digest))!=digest:
                raise ValueError("existing vault object failed digest verification")
        else:
            with target.open("xb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        prior = next((r for r in reversed(rows)
                      if r["event"]["case"]==case and r["event"]["action"]=="ingest"
                      and r["event"]["evidence"].startswith(f"watch-{prefix}-")),None)
        row=vault.append(journal,rows,action="ingest",case=case,eid=identifier,actor=actor,value=digest)
        return ("revision_ingested" if prior else "ingested"),identifier,digest,row["event"]["seq"]


def watch(root,inbox,case,actor,poll,max_bytes,stop_after):
    sig=False

    def stop(*_):
        nonlocal sig
        sig=True

    for candidate in (signal.SIGTERM,signal.SIGINT):
        signal.signal(candidate,stop)
    if inbox.is_relative_to(root) or root.is_relative_to(inbox):
        raise ValueError("vault and inbox must be separate non-overlapping directories")
    if not (root/"objects").is_dir() or (root/"objects").is_symlink() or not (root/"custody.jsonl").is_file() or (root/"custody.jsonl").is_symlink():
        raise ValueError("invalid vault storage paths")
    vault.read_log(root/"custody.jsonl")
    recent,reported={},set()
    rounds=0
    directory=os.open(inbox,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        identity=lambda st:(st.st_dev,st.st_ino)
        pinned=identity(os.fstat(directory))
        emit("watching",case=case,source="local_poll",reason="only direct, stable regular files are ingested")
        while not sig and (stop_after is None or rounds<stop_after):
            if inbox.resolve()!=inbox or identity(inbox.stat(follow_symlinks=False))!=pinned:
                raise ValueError("inbox path changed; watcher stopped")
            current={}
            for name in sorted(os.listdir(directory)):
                if sig:
                    break
                try:
                    st=os.stat(name,dir_fd=directory,follow_symlinks=False)
                except FileNotFoundError:
                    continue
                signature=stamp(st)
                current[name]=signature
                key=(name,signature)
                if key in reported:
                    continue
                if not FILENAME.fullmatch(name):
                    emit("skipped",name=name,reason="filename outside allowed portable form")
                elif not stat.S_ISREG(st.st_mode):
                    emit("skipped",name=name,reason="not a regular file; symlinks and subdirectories are not followed")
                elif st.st_nlink != 1:
                    emit("skipped",name=name,reason="hard-linked file; source identity must be exclusive")
                elif st.st_size>max_bytes:
                    emit("skipped",name=name,reason="size exceeds configured byte limit")
                elif recent.get(name)!=signature:
                    continue
                else:
                    try:
                        data=open_stable(directory,name,signature,max_bytes)
                        if data is None:
                            continue
                        status,evidence,digest,seq=commit(root,case,actor,name,data)
                    except FileNotFoundError:
                        continue
                    except FileExistsError:
                        # Custody mutation may be in progress; wait for next polling round.
                        continue
                    except (ValueError,OSError) as exc:
                        emit("error",name=name,reason=str(exc))
                        reported.add(key)
                        continue
                    emit(status,name=name,case=case,evidence=evidence,sha256=digest,sequence=seq,
                         reason={"unchanged":"this filename/content pair is already in the case",
                                 "ingested":"new stable filename/content pair",
                                 "revision_ingested":"new content for a previously ingested filename"}[status])
                reported.add(key)
            recent=current
            reported&={(name,v) for name,v in current.items()}
            rounds+=1
            if not sig and (stop_after is None or rounds<stop_after):
                time.sleep(poll)
    finally:
        os.close(directory)
    emit("stopped",case=case,reason="poll limit reached or local stop requested")
    return 0


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vault",type=Path); parser.add_argument("inbox",type=Path)
    parser.add_argument("--case",type=vault.identifier,required=True)
    parser.add_argument("--actor",type=vault.identifier,required=True)
    parser.add_argument("--poll",type=float,default=2.0)
    parser.add_argument("--max-bytes",type=int,default=4*1024*1024)
    parser.add_argument("--stop-after-polls",type=int,help="bounded run for exercise/testing")
    args=parser.parse_args()
    if not 0.02<=args.poll<=60 or not 1<=args.max_bytes<=32*1024*1024 or args.stop_after_polls is not None and args.stop_after_polls<1:
        parser.error("poll interval, file size, or poll count outside supported range")
    try:
        return watch(safe_directory(args.vault),safe_directory(args.inbox),args.case,args.actor,
                     args.poll,args.max_bytes,args.stop_after_polls)
    except (OSError,TypeError,ValueError,KeyError) as exc:
        emit("fatal",reason=str(exc))
        return 2


if __name__=="__main__":
    raise SystemExit(main())
