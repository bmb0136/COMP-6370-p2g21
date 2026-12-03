{
  pkgs ? import <nixpkgs> {},
  mkShell ? pkgs.mkShell,
  python3 ? pkgs.python3,
  ...
}: mkShell {
  packages = [
    (python3.withPackages (pp: [
      pp.libpcap
    ]))
  ];
}
