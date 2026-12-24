"""Produce a portable PyInstaller bundle and an x64 WiX MSI. Never installs either."""
import argparse
import base64
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist-windows"
BUILD = ROOT / "build-windows"
TOOLS = ROOT / "build-tools"
VERSION = "2.0.0"
WIX_HASH = "9wTcXMuWRtWEj2ccCVJn6vkLXnjTJWTJ+d3uIpzFYuYjPsyEbN9sBQLwzOSRszQ5IVK4wdBDoh0MhCcdYJ61yw=="
UPGRADE = "0F629DAE-161D-48D2-9712-4A8E58874AB2"


def compiler():
    # Pinned to the NuGet catalog digest. No machine-wide tool installation.
    TOOLS.mkdir(exist_ok=True)
    package = TOOLS / "wix.nupkg"
    if not package.exists():
        with urllib.request.urlopen("https://api.nuget.org/v3-flatcontainer/wix/4.0.6/wix.4.0.6.nupkg",
                                    timeout=60) as reply:
            content = reply.read()
        if hashlib.sha512(content).digest()!=base64.b64decode(WIX_HASH):
            raise ValueError("WiX download did not match the pinned NuGet digest.")
        package.write_bytes(content)
    if hashlib.sha512(package.read_bytes()).digest()!=base64.b64decode(WIX_HASH):
        raise ValueError("Invalid WiX package in build-tools.")
    target=TOOLS/"wix"
    with zipfile.ZipFile(package) as z:
        z.extractall(target)
    return target/"tools/net6.0/any/wix.dll"


def app_icon(path):
    from PIL import Image, ImageDraw
    icon = Image.new("RGBA",(256,256))
    draw = ImageDraw.Draw(icon)
    draw.rounded_rectangle((2,2,253,253),48,fill="#0d1623")
    points = [(128,29),(211,64),(210,126),(198,163),(170,197),(128,226),
              (86,197),(58,163),(46,126),(45,64),(128,29)]
    draw.line(points,fill="#4be0c2",width=14,joint="curve")
    draw.polygon([(74,92),(128,161),(184,75),(128,120)],fill="#4be0c2")
    icon.save(path,sizes=[(s,s) for s in (16,24,32,48,64,128,256)])


def freeze():
    icon=BUILD/"Vigil.ico"
    app_icon(icon)
    args=[sys.executable,"-m","PyInstaller","--noconfirm","--onedir","--noupx",
          "--console","--name","Vigil","--icon",str(icon),"--log-level","WARN",
          "--workpath",str(BUILD/"work"),"--specpath",str(BUILD),"--distpath",str(BUILD/"bundle"),
          "--hidden-import","win32timezone","--collect-submodules","uvicorn",
          "--collect-data","reportlab","--copy-metadata","argon2-cffi",
          "--exclude-module","tkinter","--exclude-module","pytest","--exclude-module","IPython"]
    for resource in ("dashboard.html","LICENSE","vigil_windows/console.html","vigil_windows/rules.yml",
                     "vigil_windows/ui"):
        dest=resource if (ROOT/resource).is_dir() else str(Path(resource).parent)
        args.extend(["--add-data",f"{ROOT/resource};{dest}"])
    subprocess.run([*args,str(ROOT/"run_windows.py")],cwd=ROOT,check=True)
    return BUILD/"bundle"/"Vigil"


def identity(name):
    return "v"+hashlib.sha256(name.casefold().encode()).hexdigest()[:30]


def manifest(folder):
    node = ET.SubElement
    wxs = ET.Element("Wix",xmlns="http://wixtoolset.org/schemas/v4/wxs")
    product = node(wxs,"Package",Name="Vigil",Language="1033",Manufacturer="Vigil Project",
                   Version=VERSION,UpgradeCode=UPGRADE,Scope="perMachine",InstallerVersion="500")
    node(product,"MajorUpgrade",DowngradeErrorMessage="A newer version of Vigil is already installed.")
    node(product,"MediaTemplate",EmbedCab="yes")
    node(product,"Icon",Id="VigilIcon",SourceFile=str(BUILD/"Vigil.ico"))
    node(product,"Property",Id="ARPPRODUCTICON",Value="VigilIcon")
    program = node(product,"StandardDirectory",Id="ProgramFiles64Folder")
    menu = node(product,"StandardDirectory",Id="ProgramMenuFolder")
    install = node(program,"Directory",Id="INSTALLFOLDER",Name="Vigil")
    feature = node(product,"Feature",Id="VigilApp",Title="Vigil",Level="1")
    dirs={folder:install}
    for item in sorted(folder.rglob("*")):
        rel = item.relative_to(folder).as_posix()
        if item.is_dir():
            dirs[item]=node(dirs[item.parent],"Directory",Id=identity(rel),Name=item.name)
            continue
        component = identity("component/"+rel)
        guid=str(uuid.uuid5(uuid.UUID(UPGRADE),rel.casefold())).upper()
        entry = node(dirs[item.parent],"Component",Id=component,Guid=guid,Bitness="always64")
        file = node(entry,"File",Id=identity(rel),Source=str(item),KeyPath="yes")
        if rel=="Vigil.exe":
            node(file,"Shortcut",Id="VigilStart",Directory=menu.attrib["Id"],Name="Vigil",
                 WorkingDirectory="INSTALLFOLDER",Advertise="yes",Icon="VigilIcon")
            node(entry,"ServiceControl",Id="UnregisterVigil",Name="VigilEndpoint",
                 Stop="uninstall",Remove="uninstall",Wait="yes")
        node(feature,"ComponentRef",Id=component)
    xml=BUILD/"Vigil.wxs"
    ET.ElementTree(wxs).write(xml,encoding="utf-8",xml_declaration=True)
    return xml


def package(folder,portable):
    # Refresh the dashboard assets even when reusing the Python build.
    for page in (ROOT/"vigil_windows"/"ui").glob("*.*"):
        shutil.copyfile(page,folder/"_internal"/"vigil_windows"/"ui"/page.name)
    prefix=OUT/f"Vigil-{VERSION}-x64"
    archive=Path(str(prefix)+"-portable.zip")
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for f in sorted(folder.rglob("*")):
            if f.is_file():
                z.write(f,"Vigil/"+f.relative_to(folder).as_posix())
    outputs=[archive]
    if not portable:
        msi=Path(str(prefix)+".msi")
        subprocess.run(["dotnet","--roll-forward","Major",str(compiler()),"build","-arch","x64",
                        "-pdbtype","none","-o",str(msi),str(manifest(folder))],cwd=BUILD,check=True)
        outputs.append(msi)
    checksums=[]
    for file in outputs:
        checksums.append(hashlib.sha256(file.read_bytes()).hexdigest()+"  "+file.name)
    (OUT/"SHA256SUMS.txt").write_text("\n".join(checksums)+"\n",encoding="ascii")
    print("\n".join(checksums))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--portable-only",action="store_true",help="Skip the MSI and .NET build dependency")
    parser.add_argument("--reuse-bundle",action="store_true",help="Only repackage the last frozen build")
    args=parser.parse_args()
    if sys.platform!="win32" or sys.maxsize<=2**32:
        raise SystemExit("Build on Windows with x64 Python.")
    if not args.portable_only and not shutil.which("dotnet"):
        raise SystemExit("Install the .NET runtime for WiX or build with --portable-only.")
    for path in (BUILD,OUT):
        path.mkdir(exist_ok=True)
    folder=BUILD/"bundle"/"Vigil" if args.reuse_bundle else freeze()
    subprocess.run([str(folder/"Vigil.exe"),"--help"],check=True,stdout=subprocess.DEVNULL)
    package(folder,args.portable_only)


if __name__=="__main__":
    main()
