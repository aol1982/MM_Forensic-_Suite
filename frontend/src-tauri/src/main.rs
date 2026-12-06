// Evita la ventana de consola adicional en Windows (release).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    mm_forensic_suite_lib::run()
}
