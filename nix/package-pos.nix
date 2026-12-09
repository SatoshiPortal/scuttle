{
	craneLib, pkgs, lib,
	gitHash ? "unknown",
	targets ? [ "x86_64-unknown-linux-gnu" ],
}:

# posd, the point-of-sale service, with its terminal PWA embedded.
#
# Built with cargo-zigbuild against glibc 2.17 on Linux (matching
# nix/package-server.nix), so the binary runs on any distro or container
# without depending on the Nix store. The PWA is built from the committed
# package-lock.json and handed to pos/build.rs through POS_WEB_DIST.

let
	crateInfo = craneLib.crateNameFromCargoToml {
		cargoToml = ./../pos/Cargo.toml;
	};

	webDist = pkgs.buildNpmPackage {
		pname = "bark-pos-web";
		version = crateInfo.version;
		src = lib.fileset.toSource {
			root = ./../pos/web;
			fileset = lib.fileset.difference ./../pos/web (lib.fileset.unions [
				(lib.fileset.maybeMissing ./../pos/web/node_modules)
				(lib.fileset.maybeMissing ./../pos/web/dist)
			]);
		};
		# Reads the dependency hashes from package-lock.json, so no separate
		# npmDepsHash has to be kept in sync.
		npmDeps = pkgs.importNpmLock { npmRoot = ./../pos/web; };
		npmConfigHook = pkgs.importNpmLock.npmConfigHook;
		installPhase = ''
			cp -r dist $out
		'';
	};

	src = lib.fileset.toSource {
		root = ./..;
		fileset = lib.fileset.unions [
			(craneLib.fileset.commonCargoSources ./..)
			./../server-rpc/protos
			./../pos/src/database/migrations
			# The neutral brand, which posd embeds from the source tree.
			./../pos/web/public/brands/default
		];
	};

	cargoVendorDir = craneLib.vendorCargoDeps { inherit src; };

	commonSettings = {
		pname = "bark-pos";
		version = crateInfo.version;
		inherit src cargoVendorDir;
		strictDeps = true;
		doCheck = false;

		dontStrip = true;
		CARGO_PROFILE_RELEASE_STRIP = "symbols";

		nativeBuildInputs = with pkgs; [
			pkg-config
			protobuf
			llvmPackages.clang-unwrapped
		];

		GIT_HASH = gitHash;
		POS_WEB_DIST = webDist;
		LIBCLANG_PATH = "${pkgs.llvmPackages.clang-unwrapped.lib}/lib/";

		passthru = { inherit webDist; };
	};

	glibcVersion = "2.17";

	zigTargetMap = {
		"x86_64-unknown-linux-gnu"  = "x86_64-linux-gnu.${glibcVersion}";
		"x86_64-unknown-linux-musl" = "x86_64-linux-musl";
	};

	zigbuildTarget = target:
		if lib.hasSuffix "-linux-gnu" target then "${target}.${glibcVersion}" else target;

	makeZigCC = zigTarget: pkgs.writeShellScript "cc-${zigTarget}" ''
		args=()
		for arg in "$@"; do
			[[ "$arg" == --target=* ]] && continue
			args+=("$arg")
		done
		exec ${pkgs.zig}/bin/zig cc -target ${zigTarget} "''${args[@]}"
	'';

	underscored  = target: builtins.replaceStrings ["-"] ["_"] target;
	ccVar        = target: "CC_${underscored target}";
	rustFlagsVar = target: "CARGO_TARGET_${lib.strings.toUpper (underscored target)}_RUSTFLAGS";

	mkZigTarget = target:
		craneLib.buildPackage (commonSettings
			// {
				nativeBuildInputs = commonSettings.nativeBuildInputs ++ (with pkgs; [
					zig
					cargo-zigbuild
				]);
				"${ccVar target}"  = "${makeZigCC zigTargetMap.${target}}";
				CARGO_BUILD_TARGET = target;
				preBuild = ''
					export XDG_CACHE_HOME=$TMPDIR/xdg_cache
					mkdir -p $XDG_CACHE_HOME
					export CARGO_ZIGBUILD_CACHE_DIR=$TMPDIR/cargo-zigbuild-cache
					mkdir -p $CARGO_ZIGBUILD_CACHE_DIR
					export ${rustFlagsVar target}="''${${rustFlagsVar target}:-} --remap-path-prefix=$PWD=/build"
				'';
				buildPhaseCargoCommand = ''
					cargoBuildLog=$(mktemp cargoBuildLogXXXX.json)
					cargo zigbuild --release --locked -p bark-pos --target ${zigbuildTarget target} \
						--message-format json-render-diagnostics >"$cargoBuildLog"
				'';
			}
		);

	mkNativeTarget = target:
		craneLib.buildPackage (commonSettings
			// {
				CARGO_BUILD_TARGET = target;
				preBuild = ''
					export ${rustFlagsVar target}="''${${rustFlagsVar target}:-} --remap-path-prefix=$PWD=/build"
				'';
				buildPhaseCargoCommand = ''
					cargoBuildLog=$(mktemp cargoBuildLogXXXX.json)
					cargo build --release --locked -p bark-pos --target ${target} \
						--message-format json-render-diagnostics >"$cargoBuildLog"
				'';
			}
		);

	mkTarget = target:
		if builtins.hasAttr target zigTargetMap
		then mkZigTarget target
		else mkNativeTarget target;

in (lib.genAttrs targets mkTarget) // { inherit webDist; }
