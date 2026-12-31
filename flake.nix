{
  description = "spawn: declarative, disposable environments";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: {
        default = pkgs.buildGoModule {
          pname = "spawn";
          version = "dev-${self.shortRev or "dirty"}";
          src = self;
          vendorHash = "sha256-pbA/AlBz3cQYRTMnQ/qBPcinYOKokrBLNhkbRTq54gE=";
          ldflags = [ "-s" "-w" "-X main.version=dev-${self.shortRev or "dirty"}" ];
          # The unit tests only; the integration tests need podman and a nix store.
          checkFlags = [ "-short" ];
          # Some tests write under $HOME, which the sandbox does not have.
          preCheck = "export HOME=$TMPDIR";
          nativeBuildInputs = [ pkgs.installShellFiles ];
          postInstall = ''
            installShellCompletion --cmd spawn \
              --bash <($out/bin/spawn completion bash) \
              --zsh <($out/bin/spawn completion zsh) \
              --fish <($out/bin/spawn completion fish)
          '';
          meta = {
            description = "Declarative, disposable environments from nixpkgs, in rootless podman";
            homepage = "https://github.com/tristanqtn/spawn";
            license = pkgs.lib.licenses.mit;
            mainProgram = "spawn";
            platforms = systems;
          };
        };
      });
    };
}
