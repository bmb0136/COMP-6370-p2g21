{
  pkgs ? import <nixpkgs> {},
  mkShell ? pkgs.mkShell,
  python3 ? pkgs.python3,
  libpcap ? pkgs.libpcap,
  gcc ? pkgs.gcc,
  ...
}: mkShell {
  packages = [
    gcc
    (python3.withPackages (pp: [ ]))
    libpcap
  ];
}
