{
  pkgs,
  fetchPypi,
  buildPythonPackage,
  setuptools,
  cython,
  ...
}: buildPythonPackage (finalAttrs: {
  pname = "python-libpcap";
  version = "0.5.4";

  src = fetchPypi {
    pname = "python_libpcap";
    inherit (finalAttrs) version;
    hash = "sha256-7KBZ3m2VvOuMWPU+UqmYUdrVhcii/dj0rs76GfMoJtc=";
  };

  doCheck = false;

  pyproject = true;
  build-system = [
    setuptools
    cython
  ];

  propagatedBuildInputs = [ pkgs.libpcap ];
})
