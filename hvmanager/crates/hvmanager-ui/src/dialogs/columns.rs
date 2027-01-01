//! Chooses the columns of the list of virtual machines, and their order.

use rustolonia::Result;

use super::form::{Command, Dialog, Form, Page, open_dialog};
use crate::state::AppState;
use crate::vm_list::VmColumn;

type Columns = Vec<VmColumn>;

pub fn open_columns_dialog(state: &AppState) -> Result<()> {
    let dialog = Dialog {
        title: "Add/Remove Columns".to_owned(),
        size: (520.0, 620.0),
        accept: "OK",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Columns", render)],
        submit: |form| {
            let columns = form.draft().clone();
            form.state.set_columns(columns);
            form.close();
        },
    };
    open_dialog(state, "", dialog, state.columns.get_untracked())?;
    Ok(())
}

fn render(form: &Form<Columns>) -> Result<()> {
    let shown = form.draft().clone();
    form.heading("Shown, from left to right")?;
    for (index, column) in shown.iter().copied().enumerate() {
        let mut buttons: Vec<Command<'_, Columns>> = Vec::new();
        if index > 0 {
            buttons.push((
                "Move Up",
                Box::new(move |form| form.change(|columns| move_column(columns, column, -1))),
            ));
        }
        if index + 1 < shown.len() {
            buttons.push((
                "Move Down",
                Box::new(move |form| form.change(|columns| move_column(columns, column, 1))),
            ));
        }
        // The list makes no sense without it.
        if column != VmColumn::Name {
            buttons.push((
                "Remove",
                Box::new(move |form| form.change(|columns| columns.retain(|other| *other != column))),
            ));
        }
        form.item(column.label(), buttons)?;
    }
    form.heading("Available")?;
    let available: Columns = VmColumn::ALL
        .into_iter()
        .filter(|column| !shown.contains(column))
        .collect();
    if available.is_empty() {
        form.note("All columns are shown.")?;
    }
    for column in available {
        form.item(
            column.label(),
            vec![(
                "Add",
                Box::new(move |form: &Form<Columns>| form.change(|columns| columns.push(column))),
            )],
        )?;
    }
    form.buttons(vec![(
        "Restore Defaults",
        Box::new(|form| form.change(|columns| *columns = VmColumn::DEFAULT.to_vec())),
    )])
}

fn move_column(columns: &mut Columns, column: VmColumn, by: isize) {
    let from = columns.iter().position(|other| *other == column);
    if let Some((from, to)) = from.and_then(|from| Some((from, from.checked_add_signed(by)?)))
        && to < columns.len()
    {
        columns.swap(from, to);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_stay_in_the_list_when_they_move() {
        let mut columns = vec![VmColumn::Name, VmColumn::State];
        move_column(&mut columns, VmColumn::State, -1);
        assert_eq!(columns, [VmColumn::State, VmColumn::Name]);
        move_column(&mut columns, VmColumn::State, -1);
        move_column(&mut columns, VmColumn::Name, 1);
        assert_eq!(columns, [VmColumn::State, VmColumn::Name]);
    }
}
