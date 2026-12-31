//! Quick Create Virtual Machine dialog (single-step rapid VM provisioning from ISO or VHDX).

use hvmanager_core::{QuickCreateSpec, SECURE_BOOT_TEMPLATES, VirtualSwitchInfo};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, HorizontalAlignment, Orientation, Result,
    ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;
use crate::theme;

/// Open the Quick Create Virtual Machine dialog for `server_key`.
pub fn open_quick_create_dialog(
    state: &AppState,
    server_key: String,
    switches: Vec<VirtualSwitchInfo>,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Quick Create Virtual Machine — {server_key}"))?;
    window.set_width(600.0)?;
    window.set_height(600.0)?;

    let root = DockPanel::new()?;
    let form = StackPanel::new()?;
    form.set_orientation(Orientation::Vertical)?;
    form.set_margin(Thickness::uniform(18.0))?;
    form.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Quick Create Virtual Machine")?;
    form.children()?.add(title)?;

    let sub = TextBlock::new()?;
    sub.classes()?.add("muted")?;
    sub.set_text("Rapidly create a Generation 2 virtual machine from a local ISO image or existing VHD/VHDX disk.")?;
    sub.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    form.children()?.add(sub)?;

    // Quick OS Preset strip
    let preset_lbl = TextBlock::new()?;
    preset_lbl.classes()?.add("section-heading")?;
    preset_lbl.set_text("Operating System Preset")?;
    form.children()?.add(preset_lbl)?;

    let name_box = TextBox::new()?;
    name_box.set_text("Quick VM")?;

    let src_box = TextBox::new()?;
    src_box.set_placeholder_text(r"C:\ISOs\install.iso  or  C:\VMs\template.vhdx (optional)")?;

    let mem_box = TextBox::new()?;
    mem_box.set_text("4096")?;

    let cpu_box = TextBox::new()?;
    cpu_box.set_text("2")?;

    let disk_box = TextBox::new()?;
    disk_box.set_text("64")?;

    let gen_combo = ComboBox::new()?;
    for label in [
        "Generation 2 (UEFI, Secure Boot, SCSI — Recommended)",
        "Generation 1 (Legacy BIOS, IDE)",
    ] {
        let item = ComboBoxItem::new()?;
        item.set_content(label)?;
        gen_combo.items()?.add(item)?;
    }
    gen_combo.set_selected_index(0)?;

    let sb_cb = CheckBox::new()?;
    sb_cb.set_content("Enable UEFI Secure Boot (Generation 2)")?;
    sb_cb.set_checked(Some(true))?;

    let sb_combo = ComboBox::new()?;
    for tmpl in SECURE_BOOT_TEMPLATES {
        let item = ComboBoxItem::new()?;
        item.set_content(tmpl.label)?;
        sb_combo.items()?.add(item)?;
    }
    sb_combo.set_selected_index(0)?;

    let preset_row = StackPanel::new()?;
    preset_row.set_orientation(Orientation::Horizontal)?;
    preset_row.set_spacing(6.0)?;

    let presets: [(&str, &str, &str, &str, &str, i32); 3] = [
        ("Windows 11", "Windows 11 Dev", "4096", "4", "80", 0),
        ("Windows Server 2025", "WinServer2025", "4096", "2", "64", 0),
        ("Ubuntu Linux", "Ubuntu 24.04 LTS", "2048", "2", "40", 1),
    ];
    for (btn_label, vm_name, ram, cpus, disk_gb, sb_idx) in presets {
        let btn = Button::new()?;
        btn.set_content(btn_label)?;
        let nb = name_box.clone();
        let mb = mem_box.clone();
        let cb = cpu_box.clone();
        let db = disk_box.clone();
        let gc = gen_combo.clone();
        let sb = sb_cb.clone();
        let sbc = sb_combo.clone();
        btn.on_click(&scope, move |_| {
            let _ = nb.set_text(vm_name);
            let _ = mb.set_text(ram);
            let _ = cb.set_text(cpus);
            let _ = db.set_text(disk_gb);
            let _ = gc.set_selected_index(0);
            let _ = sb.set_checked(Some(true));
            let _ = sbc.set_selected_index(sb_idx);
        })?;
        preset_row.children()?.add(btn)?;
    }
    form.children()?.add(preset_row)?;

    // VM Name
    let name_lbl = TextBlock::new()?;
    name_lbl.set_text("Virtual machine name:")?;
    form.children()?.add(name_lbl)?;
    form.children()?.add(name_box.clone())?;

    // Local Installation Source
    let src_lbl = TextBlock::new()?;
    src_lbl.set_text("Local installation source (.iso or .vhdx/.vhd on Hyper-V host):")?;
    form.children()?.add(src_lbl)?;
    form.children()?.add(src_box.clone())?;

    // Virtual Switch
    let sw_lbl = TextBlock::new()?;
    sw_lbl.set_text("Virtual Switch:")?;
    form.children()?.add(sw_lbl)?;
    let sw_combo = ComboBox::new()?;
    let none_item = ComboBoxItem::new()?;
    none_item.set_content("Not Connected")?;
    sw_combo.items()?.add(none_item)?;
    for sw in &switches {
        let item = ComboBoxItem::new()?;
        item.set_content(format!("{} ({})", sw.name, sw.switch_type.label()))?;
        sw_combo.items()?.add(item)?;
    }
    sw_combo.set_selected_index(if switches.is_empty() { 0 } else { 1 })?;
    form.children()?.add(sw_combo.clone())?;

    // Hardware quick row (RAM / vCPUs / New Disk Size GB)
    let hw_row = StackPanel::new()?;
    hw_row.set_orientation(Orientation::Horizontal)?;
    hw_row.set_spacing(10.0)?;

    let add_num_col = |label: &str, box_ref: &TextBox| -> Result<StackPanel> {
        let col = StackPanel::new()?;
        col.set_orientation(Orientation::Vertical)?;
        col.set_spacing(4.0)?;
        let l = TextBlock::new()?;
        l.classes()?.add("muted")?;
        l.set_text(label)?;
        box_ref.set_width(140.0)?;
        col.children()?.add(l)?;
        col.children()?.add(box_ref.clone())?;
        Ok(col)
    };
    hw_row.children()?.add(add_num_col("Startup RAM (MB):", &mem_box)?)?;
    hw_row.children()?.add(add_num_col("Virtual CPUs:", &cpu_box)?)?;
    hw_row.children()?.add(add_num_col("New VHDX Size (GB):", &disk_box)?)?;
    form.children()?.add(hw_row)?;

    let gen_lbl = TextBlock::new()?;
    gen_lbl.set_text("Generation:")?;
    form.children()?.add(gen_lbl)?;
    form.children()?.add(gen_combo.clone())?;

    form.children()?.add(sb_cb.clone())?;
    let sb_lbl = TextBlock::new()?;
    sb_lbl.classes()?.add("muted")?;
    sb_lbl.set_text("Secure Boot template:")?;
    form.children()?.add(sb_lbl)?;
    form.children()?.add(sb_combo.clone())?;

    let start_cb = CheckBox::new()?;
    start_cb.set_content("Start virtual machine immediately after creation")?;
    start_cb.set_checked(Some(false))?;
    form.children()?.add(start_cb.clone())?;

    // Footer buttons
    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let create_btn = Button::new()?;
    create_btn.classes()?.add("primary")?;
    create_btn.set_content("Create Virtual Machine")?;
    {
        let st = state.clone();
        let sk = server_key;
        let sw_ids: Vec<String> = switches.into_iter().map(|s| s.id).collect();
        let win = window.clone();
        create_btn.on_click(&scope, move |_| {
            let name = name_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if name.is_empty() {
                return;
            }
            let install_source_path = src_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            let startup_memory_mb = mem_box
                .text()
                .ok()
                .flatten()
                .unwrap_or_default()
                .trim()
                .parse::<u64>()
                .unwrap_or(4096)
                .max(512);
            let virtual_processors = cpu_box
                .text()
                .ok()
                .flatten()
                .unwrap_or_default()
                .trim()
                .parse::<u32>()
                .unwrap_or(2)
                .max(1);
            let new_disk_size_gb = disk_box
                .text()
                .ok()
                .flatten()
                .unwrap_or_default()
                .trim()
                .parse::<u64>()
                .unwrap_or(64)
                .max(16);
            let generation = if gen_combo.selected_index().unwrap_or(0) == 1 {
                1
            } else {
                2
            };
            let sw_idx = sw_combo.selected_index().unwrap_or(0);
            let switch_id = if sw_idx > 0 {
                sw_ids.get((sw_idx - 1) as usize).cloned()
            } else {
                None
            };
            let enable_secure_boot = sb_cb.is_checked().ok().flatten() == Some(true);
            let sb_idx = usize::try_from(sb_combo.selected_index().unwrap_or(0)).unwrap_or(0);
            let secure_boot_template_id = SECURE_BOOT_TEMPLATES
                .get(sb_idx)
                .map(|t| t.id.to_owned())
                .unwrap_or_default();
            let start_after_create = start_cb.is_checked().ok().flatten() == Some(true);

            st.backend.send(BackendCmd::QuickCreateVm {
                server_key: sk.clone(),
                spec: QuickCreateSpec {
                    name,
                    generation,
                    startup_memory_mb,
                    virtual_processors,
                    switch_id,
                    install_source_path,
                    new_disk_size_gb,
                    enable_secure_boot,
                    secure_boot_template_id,
                    start_after_create,
                },
            });
            let _ = win.close();
        })?;
    }

    let cancel_btn = Button::new()?;
    cancel_btn.set_content("Cancel")?;
    {
        let win = window.clone();
        cancel_btn.on_click(&scope, move |_| {
            let _ = win.close();
        })?;
    }

    footer.children()?.add(create_btn)?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&form)?;
    root.children()?.add(footer_border)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}
