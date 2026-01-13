let
  pkgs = import <nixpkgs> {
    overlays = [
      (import (builtins.fetchTarball "https://github.com/oxalica/rust-overlay/archive/master.tar.gz"))
    ];
  };
  rust-toolchain = pkgs.rust-bin.stable.latest.default.override {
    extensions = [ "rust-src" ];
    targets = [
      "wasm32-wasip1"
      "wasm32-unknown-unknown"
    ];
  };

in
pkgs.mkShell {
  packages = with pkgs; [
    rust-toolchain
    rust-analyzer
  ];
}
