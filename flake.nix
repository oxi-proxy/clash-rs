{
  description = "CodeRabbit and CodSpeed tooling for ClashRS";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    llm-agents = {
      url = "github:numtide/llm-agents.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    itsusinn-nix = {
      url = "github:Itsusinn/itsusinn-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      llm-agents,
      itsusinn-nix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forEachSystem = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forEachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          coderabbitCli = llm-agents.packages.${system}.coderabbit-cli;
          itsusinnPkgs = itsusinn-nix.packages.${system};
        in
        {
          default = self.packages.${system}.coderabbit;
          coderabbit = pkgs.symlinkJoin {
            pname = "coderabbit";
            inherit (coderabbitCli) version meta;
            paths = [ coderabbitCli ];
            nativeBuildInputs = [ pkgs.makeWrapper ];
            postBuild = ''
              rm "$out/bin/coderabbit" "$out/bin/cr"
              makeWrapper "${coderabbitCli}/bin/coderabbit" "$out/bin/coderabbit" \
                --inherit-argv0 \
                --suffix PATH : "${pkgs.lib.makeBinPath [ pkgs.git ]}"
              ln -s coderabbit "$out/bin/cr"
            '';
          };
          cargo-codspeed = pkgs.cargo-codspeed;
          codspeed = itsusinnPkgs.codspeed;
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          valgrind-codspeed = itsusinnPkgs.valgrind-codspeed;
        }
      );

      devShells = forEachSystem (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          selfPkgs = self.packages.${system};
        in
        {
          default = pkgs.mkShellNoCC {
            packages = [
              selfPkgs.coderabbit
              selfPkgs.cargo-codspeed
              selfPkgs.codspeed
            ];
          };

          codspeed = pkgs.mkShellNoCC {
            packages = [
              selfPkgs.cargo-codspeed
              selfPkgs.codspeed
            ]
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              selfPkgs.valgrind-codspeed
            ];
          };
        }
      );

      formatter = forEachSystem (system: nixpkgs.legacyPackages.${system}.nixfmt);
    };
}
