mod dump;
mod gui;
mod panic_handler;
mod texture;
mod util;

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use eframe::egui_wgpu::WgpuConfiguration;
use eframe::wgpu;
use eframe::{egui::ViewportBuilder, egui_wgpu::WgpuSetupCreateNew};
use env_logger::Env;
use game_detector::InstalledGame;
use log::info;
use tiger_pkg::{DestinyVersion, GameVersion, PackageManager, Version, package_manager};

use crate::gui::QuickTagApp;

#[derive(clap::Parser, Debug)]
#[command(author, version, about, long_about = None, disable_version_flag(true))]
struct Args {
    /// Path to packages directory
    packages_path: Option<String>,

    /// Game version for the specified packages directory
    #[arg(short, value_enum)]
    version: Option<GameVersion>,

    /// Optional subcommand. When omitted, the GUI launches (default behaviour).
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Emit the scanned data as flat TSV files (grep-friendly, intended for AI /
    /// vibecoding workflows). Reuses the existing tag cache; does not launch the
    /// GUI. See the generated MANIFEST.md for the file set + example queries.
    Dump {
        /// Directory to write the TSV files into. Created if missing.
        #[arg(long = "out")]
        out: PathBuf,
    },
}

fn main() -> eframe::Result<()> {
    panic_handler::install_hook(None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    let _rt_guard = rt.enter();

    env_logger::Builder::from_env(
        Env::default().default_filter_or("info,wgpu_core=warn,wgpu_hal=error,naga=warn"),
    )
    .init();
    let args = Args::parse();

    let packages_path = if let Some(packages_path) = args.packages_path {
        packages_path
    } else if let Some(path) = find_d2_packages_path() {
        let mut path = std::path::PathBuf::from(path);
        path.push("packages");
        path.to_str().unwrap().to_string()
    } else {
        panic!("Could not find Destiny 2 packages directory");
    };

    info!(
        "Initializing package manager for version {:?} at '{}'",
        args.version, packages_path
    );
    let pm = PackageManager::new(
        packages_path,
        args.version
            .unwrap_or(GameVersion::Destiny(DestinyVersion::Destiny2TheEdgeOfFate)),
        None,
    )
    .unwrap();

    tiger_pkg::initialize_package_manager(&Arc::new(pm));

    quicktag_core::classes::initialize_reference_names();

    // If a subcommand was requested, run it instead of the GUI. The dump path
    // reuses the already-initialized package manager so the cache lookup
    // resolves package ids / entries correctly.
    if let Some(Command::Dump { out }) = &args.command {
        if let Err(e) = dump::run(out) {
            eprintln!("dump failed: {e:?}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let native_options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: ViewportBuilder::default()
            .with_title(format!(
                "Quicktag - {} ({:?})",
                package_manager().version.name(),
                package_manager().platform
            ))
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../quicktag.png"))
                    .expect("Failed to load icon"),
            ),
        persist_window: true,
        wgpu_options: WgpuConfiguration {
            wgpu_setup: eframe::egui_wgpu::WgpuSetup::CreateNew(WgpuSetupCreateNew {
                instance_descriptor: wgpu::InstanceDescriptor {
                    backends: wgpu::Backends::PRIMARY,
                    ..Default::default()
                },
                device_descriptor: Arc::new(|_adapter| wgpu::DeviceDescriptor {
                    required_features: wgpu::Features::TEXTURE_COMPRESSION_BC
                        | wgpu::Features::TEXTURE_COMPRESSION_BC_SLICED_3D
                        | wgpu::Features::TEXTURE_BINDING_ARRAY
                        | wgpu::Features::TEXTURE_FORMAT_16BIT_NORM,
                    required_limits: wgpu::Limits::default(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    eframe::run_native(
        "Quicktag",
        native_options,
        Box::new(|cc| Ok(Box::new(QuickTagApp::new(cc)))),
    )
}

fn find_d2_packages_path() -> Option<String> {
    let mut installations = game_detector::find_all_games();
    installations.retain(|i| match i {
        InstalledGame::Steam(a) => a.appid == 1085660,
        InstalledGame::EpicGames(m) => m.display_name == "Destiny 2",
        InstalledGame::MicrosoftStore(p) => p.app_name == "Destiny2PCbasegame",
        _ => false,
    });

    info!("Found {} Destiny 2 installations", installations.len());

    // Sort installations, weighting Steam > Epic > Microsoft Store
    installations.sort_by_cached_key(|i| match i {
        InstalledGame::Steam(_) => 0,
        InstalledGame::EpicGames(_) => 1,
        InstalledGame::MicrosoftStore(_) => 2,
        _ => 3,
    });

    match installations.first() {
        Some(InstalledGame::Steam(a)) => Some(a.game_path.clone()),
        Some(InstalledGame::EpicGames(m)) => Some(m.install_location.clone()),
        Some(InstalledGame::MicrosoftStore(p)) => Some(p.path.clone()),
        _ => None,
    }
}
