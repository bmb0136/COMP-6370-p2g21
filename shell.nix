{
  pkgs ? import <nixpkgs> {},
  mkShell ? pkgs.mkShell,
  python3 ? pkgs.python3,
  libpcap ? pkgs.libpcap,
  ...
}: mkShell {
  packages = [
    (python3.withPackages (pp: [
      (pp.callPackage ./python-libpcap.nix {})
      pp.pkg-about
    ]))
    libpcap
  ];
}
