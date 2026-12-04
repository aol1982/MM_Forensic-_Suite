// Evita la ventana de consola adicional en Windows (release).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    ios_info_extrac_lib::run()
}
