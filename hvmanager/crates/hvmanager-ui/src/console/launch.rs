//! Opening a console without the main window: the command line, and the dialog that asks for the virtual machine.

use hvmanager_core::{ServerConnectionConfig, VmSummary};
use rustolonia::Result;

use super::{Opening, open};
use crate::credentials;
use crate::dialogs::form::{Dialog, Form, Page, open_dialog};
use crate::state::AppState;

const USAGE: &str = "\
hvmanager
    Opens the manager.

hvmanager connect
    Asks for the virtual machine to connect to.

hvmanager connect <server> <virtual machine> [options]
hvmanager connect <server> -G <identifier> [options]
    Connects to a virtual machine.

Options:
-G <identifier>: the identifier of the virtual machine, which has precedence over its name.
-C <count>: how many windows were opened before, for the place of this one.
/edit: asks for the settings of the enhanced session, also when some are saved.
/credential <name>: uses the user name and the password of a saved credential.
/user <name>: connects as another user, with /password or a question for it.
/password <password>: the password of that user.";

const SERVER_PAGE: &str = "Server";
const MACHINE_PAGE: &str = "Virtual Machine";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    Manager,
    Console(Target),
    /// Nothing that can be done: the text says why, or how to use it.
    Explain(String),
}

/// The virtual machine to connect to, as far as it is known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    server: Option<String>,
    machine: Option<String>,
    id: Option<String>,
    number: Option<u16>,
    edits_options: bool,
    /// The name of a saved one.
    credential: Option<String>,
    user: Option<String>,
    password: Option<String>,
}

/// Understand the command line, without the name of the program.
pub fn parse(arguments: impl IntoIterator<Item = String>) -> Start {
    let mut arguments = arguments.into_iter();
    match arguments.next() {
        None => Start::Manager,
        Some(first) if first.eq_ignore_ascii_case("connect") => match parse_target(arguments) {
            Ok(target) => Start::Console(target),
            Err(text) => Start::Explain(text),
        },
        Some(_) => Start::Explain(USAGE.to_owned()),
    }
}

/// An error is what to tell the user.
fn parse_target(mut arguments: impl Iterator<Item = String>) -> std::result::Result<Target, String> {
    let mut target = Target::default();
    while let Some(argument) = arguments.next() {
        let Some(option) = argument.strip_prefix(['/', '-']) else {
            if target.server.is_none() {
                target.server = Some(argument);
            } else if target.machine.is_none() {
                target.machine = Some(argument);
            } else {
                return Err(format!(
                    "\u{201c}{argument}\u{201d} is one argument too many.\n\n{USAGE}"
                ));
            }
            continue;
        };
        let option = option.trim_start_matches('-').to_lowercase();
        let mut value = || {
            let missing = || format!("The option {argument} needs a value.");
            arguments.next().ok_or_else(missing)
        };
        match option.as_str() {
            "edit" => target.edits_options = true,
            "g" => {
                let text = value()?;
                target.id =
                    Some(identifier(&text).ok_or_else(|| {
                        format!("\u{201c}{text}\u{201d} is not the identifier of a virtual machine.")
                    })?);
            }
            "c" => {
                let text = value()?;
                let number = text
                    .parse()
                    .map_err(|_| format!("\u{201c}{text}\u{201d} is not a number."));
                target.number = Some(number?);
            }
            "credential" => target.credential = Some(value()?),
            "user" => target.user = Some(value()?),
            "password" => target.password = Some(value()?),
            "?" | "h" | "help" => return Err(USAGE.to_owned()),
            _ => return Err(format!("There is no option {argument}.\n\n{USAGE}")),
        }
    }
    if target.credential.is_some() && (target.user.is_some() || target.password.is_some()) {
        return Err("A saved credential has a user and a password: it cannot be used together with others.".to_owned());
    }
    if target.password.is_some() && target.user.is_none() {
        return Err("A password needs a user.".to_owned());
    }
    if target.server.is_none() && target != Target::default() {
        return Err(format!("The name of the server is missing.\n\n{USAGE}"));
    }
    Ok(target)
}

/// A GUID, without its braces.
fn identifier(text: &str) -> Option<String> {
    let text = text.trim().trim_start_matches('{').trim_end_matches('}');
    let lengths = text.split('-').map(str::len);
    let is_hex = text.chars().all(|c| c == '-' || c.is_ascii_hexdigit());
    (is_hex && lengths.eq([8, 4, 4, 4, 12])).then(|| text.to_uppercase())
}

/// Open the console that the command line asks for, or say why not.
pub fn launch(state: &AppState, target: Target) -> Result<()> {
    let mut login = None;
    if let Some(name) = &target.credential {
        login = credentials::find(name);
        if login.is_none() {
            return explain(state, &format!("There is no saved credential \u{201c}{name}\u{201d}."));
        }
    } else if let Some(user) = &target.user {
        login = Some((user.clone(), target.password.clone().unwrap_or_default()));
    }
    let starts = target.server.is_some();
    let draft = Draft::new(state, target, login);
    let dialog = Dialog {
        title: "Virtual Machine Connection".to_owned(),
        size: (700.0, 440.0),
        accept: "Connect",
        is_danger: false,
        finishes_early: false,
        pages: vec![
            Page::new(SERVER_PAGE, render_server)
                .checked(Draft::problem)
                .then(connect),
            Page::new(MACHINE_PAGE, render_machine).checked(|draft| {
                let is_missing = draft.machine.is_none();
                is_missing.then(|| "Select a virtual machine.".to_owned())
            }),
        ],
        submit,
    };
    let form = open_dialog(state, "", dialog, draft)?;
    form.when_closed(|_| {})?;
    if starts {
        let problem = form.draft().problem();
        match problem {
            Some(problem) => form.show_error(problem),
            None => connect(&form),
        }
    }
    Ok(())
}

pub fn explain(state: &AppState, text: &str) -> Result<()> {
    crate::dialogs::open_question(state, "Hyper-V Manager", text, None, Vec::new())
}

struct Draft {
    target: Target,
    /// This computer, those of the manager, and those that were used last.
    servers: Vec<ServerConnectionConfig>,
    /// The place in the list, none for another computer.
    server: Option<usize>,
    host: String,
    uses_current_user: bool,
    user: String,
    password: String,
    saves_password: bool,
    /// Of the connected server.
    key: String,
    machines: Vec<VmSummary>,
    machine: Option<usize>,
}

impl Draft {
    fn new(state: &AppState, target: Target, login: Option<(String, String)>) -> Self {
        let preferences = state.preferences.borrow();
        let servers = known_servers(&preferences.servers, &preferences.recent_servers);
        let (server, host) = match &target.server {
            None => (servers.len().checked_sub(1).map(|_| 0), String::new()),
            Some(name) => match find_server(&servers, name) {
                Some(index) => (Some(index), String::new()),
                None => (None, name.clone()),
            },
        };
        let mut draft = Self {
            target,
            servers,
            server,
            host,
            uses_current_user: cfg!(windows),
            user: String::new(),
            password: String::new(),
            saves_password: false,
            key: String::new(),
            machines: Vec::new(),
            machine: None,
        };
        draft.read_login();
        if let Some((user, password)) = login {
            draft.uses_current_user = false;
            (draft.user, draft.password) = (user, password);
        }
        draft
    }

    /// The settings of the picked server, without the user.
    fn base(&self) -> ServerConnectionConfig {
        let known = self.server.and_then(|index| self.servers.get(index));
        known.cloned().unwrap_or_else(|| new_server(self.host.trim()))
    }

    /// Take the user that is known for the picked server.
    fn read_login(&mut self) {
        let mut config = self.base();
        if config.username.is_empty() {
            // For a recent server, the user may be in the saved password only.
            let mut other = ServerConnectionConfig {
                use_current_user: false,
                ..config.clone()
            };
            credentials::complete(&mut other);
            if !other.password.is_empty() && !config.is_local() {
                config = other;
            }
        } else {
            credentials::complete(&mut config);
        }
        self.uses_current_user = config.use_current_user;
        self.saves_password = false;
        (self.user, self.password) = (config.username, config.password);
    }

    fn problem(&self) -> Option<String> {
        if self.server.is_none() && self.host.trim().is_empty() {
            return Some("Enter the name or the address of the computer.".to_owned());
        }
        if self.uses_current_user {
            return None;
        }
        if self.user.trim().is_empty() {
            return Some("Enter the name of the user.".to_owned());
        }
        self.password
            .is_empty()
            .then(|| "Enter the password of the user.".to_owned())
    }

    fn config(&self) -> ServerConnectionConfig {
        let mut config = self.base();
        config.use_current_user = self.uses_current_user;
        if self.uses_current_user {
            config.username.clear();
            config.password.clear();
        } else {
            self.user.trim().clone_into(&mut config.username);
            config.password.clone_from(&self.password);
        }
        config
    }
}

fn new_server(host: &str) -> ServerConnectionConfig {
    let config = ServerConnectionConfig::local();
    let is_this_computer = config.label().eq_ignore_ascii_case(host);
    let other = ServerConnectionConfig {
        host: host.to_owned(),
        display_name: Some(host.to_owned()),
        ..config.clone()
    };
    if is_this_computer || other.is_local() {
        config
    } else {
        other
    }
}

fn known_servers(saved: &[ServerConnectionConfig], recent: &[String]) -> Vec<ServerConnectionConfig> {
    let mut servers: Vec<ServerConnectionConfig> = Vec::new();
    if cfg!(windows) {
        let saved_local = saved.iter().find(|server| server.is_local()).cloned();
        servers.push(saved_local.unwrap_or_else(ServerConnectionConfig::local));
    }
    let recent = recent.iter().map(|host| new_server(host));
    for server in saved.iter().cloned().chain(recent) {
        if find_server(&servers, &server.host).is_none() {
            servers.push(server);
        }
    }
    servers
}

fn find_server(servers: &[ServerConnectionConfig], name: &str) -> Option<usize> {
    let name = new_server(name.trim()).host;
    let is_it = |server: &ServerConnectionConfig| {
        server.host.eq_ignore_ascii_case(&name) || server.label().eq_ignore_ascii_case(&name)
    };
    servers.iter().position(is_it)
}

fn render_server(form: &Form<Draft>) -> Result<()> {
    let (servers, server, host, uses_current_user, user, password, saves_password) = {
        let draft = form.draft();
        (
            draft.servers.clone(),
            draft.server,
            draft.host.clone(),
            draft.uses_current_user,
            draft.user.clone(),
            draft.password.clone(),
            draft.saves_password,
        )
    };
    let count = servers.len();
    let mut labels: Vec<String> = servers
        .iter()
        .map(|server| {
            if server.is_local() {
                format!("This computer ({})", server.label())
            } else {
                server.label().to_owned()
            }
        })
        .collect();
    labels.push("Another computer…".to_owned());
    form.select("Server:", &labels, Some(server.unwrap_or(count)), move |form, index| {
        let picked = (index < count).then_some(index);
        if form.draft().server != picked {
            form.change(|draft| {
                draft.server = picked;
                draft.read_login();
            });
        }
    })?;
    if server.is_none() {
        let host = form.text("Name or address:", &host, |draft, value| draft.host = value)?;
        host.set_placeholder_text("host.example.com")?;
    }
    if cfg!(windows) {
        form.toggle("Connect as another user", !uses_current_user, |draft, value| {
            draft.uses_current_user = !value;
        })?;
    }
    if !uses_current_user {
        let user = form.text("User name:", &user, |draft, value| draft.user = value)?;
        user.set_placeholder_text("DOMAIN\\user or user@domain")?;
        let password = form.text("Password:", &password, |draft, value| draft.password = value)?;
        password.set_password_char('●' as u16)?;
        if credentials::CAN_SAVE {
            form.check("Remember the password", saves_password, |draft, value| {
                draft.saves_password = value;
            })?;
        }
    }
    Ok(())
}

/// Connect to the server, then open the console when the virtual machine is known, or ask for it.
fn connect(form: &Form<Draft>) {
    let config = form.draft().config();
    let host = config.host.clone();
    form.begin(format!("Connecting to {}…", config.label()));
    let this = form.clone();
    let key = form.state.connect_for_console(config, move |state, result| {
        this.end();
        if this.is_closed() {
            return;
        }
        if let Err(err) = result {
            this.show_error(err);
            return;
        }
        remember(&this, &host);
        let key = this.draft().key.clone();
        let mut machines = state.server(&key).map(|server| server.vms).unwrap_or_default();
        machines.sort_by_key(|vm| vm.name.to_lowercase());
        let found = find_machine(&this.draft().target, &machines);
        {
            let mut draft = this.draft_mut();
            draft.machines = machines;
            draft.machine = found.clone().ok().flatten();
            // The user can pick another one.
            draft.target.machine = None;
            draft.target.id = None;
        }
        match found {
            Ok(Some(_)) => submit(&this),
            Ok(None) => this.go_to(MACHINE_PAGE),
            Err(problem) => {
                this.go_to(MACHINE_PAGE);
                this.show_error(problem);
            }
        }
    });
    form.draft_mut().key = key;
}

fn remember(form: &Form<Draft>, host: &str) {
    let (saves, user, password) = {
        let draft = form.draft();
        let saves = draft.saves_password && !draft.uses_current_user;
        (saves, draft.user.trim().to_owned(), draft.password.clone())
    };
    let recent = host.to_owned();
    form.state
        .change_preferences(|preferences| preferences.remember_server(&recent));
    if saves && let Err(err) = credentials::save(&credentials::name_of(host), &user, &password) {
        form.state.report_error(format!("Cannot remember the password: {err}"));
    }
}

/// The place of the virtual machine that the target names, if it does. An error says why it is not there.
fn find_machine(target: &Target, machines: &[VmSummary]) -> std::result::Result<Option<usize>, String> {
    if let Some(id) = &target.id {
        let found = machines.iter().position(|vm| vm.id.eq_ignore_ascii_case(id));
        if found.is_some() {
            return Ok(found);
        }
    }
    let Some(name) = &target.machine else {
        let missing = target
            .id
            .as_ref()
            .map(|id| format!("There is no virtual machine {id} on the server."));
        return missing.map_or(Ok(None), Err);
    };
    let mut found = machines.iter().enumerate();
    let mut found = found.by_ref().filter(|(_, vm)| vm.name.eq_ignore_ascii_case(name));
    match (found.next(), found.next()) {
        (Some((index, _)), None) => Ok(Some(index)),
        (Some(_), Some(_)) => Err(format!(
            "Several virtual machines have the name \u{201c}{name}\u{201d}."
        )),
        (None, _) => Err(format!(
            "There is no virtual machine \u{201c}{name}\u{201d} on the server."
        )),
    }
}

fn render_machine(form: &Form<Draft>) -> Result<()> {
    let (machines, machine) = {
        let draft = form.draft();
        (draft.machines.clone(), draft.machine)
    };
    if machines.is_empty() {
        return form.note("The server has no virtual machines, or the user may not see them.");
    }
    let labels: Vec<String> = machines
        .iter()
        .map(|vm| format!("{} ({})", vm.name, vm.state_label()))
        .collect();
    form.select("Virtual machine:", &labels, machine, |form, index| {
        form.draft_mut().machine = Some(index);
    })?;
    Ok(())
}

fn submit(form: &Form<Draft>) {
    let (key, id, opening) = {
        let draft = form.draft();
        let Some(vm) = draft.machine.and_then(|index| draft.machines.get(index)) else {
            return;
        };
        let opening = Opening {
            edits_options: draft.target.edits_options,
            number: draft.target.number,
        };
        (draft.key.clone(), vm.id.clone(), opening)
    };
    match open(&form.state, &key, &id, opening) {
        // The application ends with its last window, so the console comes first.
        Ok(()) => form.close(),
        Err(err) => form.show_error(format!("Cannot open the console: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "417bf483-e5ff-4a05-91a0-4fe61e0866f3";

    fn start(line: &str) -> Start {
        parse(line.split_whitespace().map(str::to_owned))
    }

    fn target(line: &str) -> Target {
        match start(line) {
            Start::Console(target) => target,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn a_command_line_names_a_machine() {
        assert_eq!(start(""), Start::Manager);
        assert_eq!(target("connect"), Target::default());
        let by_name = target("connect host vm /EDIT -C 3 /user me /password secret");
        assert_eq!(
            (by_name.server.as_deref(), by_name.machine.as_deref()),
            (Some("host"), Some("vm"))
        );
        assert_eq!((by_name.number, by_name.edits_options), (Some(3), true));
        assert_eq!(
            (by_name.user.as_deref(), by_name.password.as_deref()),
            (Some("me"), Some("secret"))
        );
        let by_id = target(&format!("connect host -G {{{ID}}}"));
        assert_eq!(by_id.id, Some(ID.to_uppercase()));
    }

    #[test]
    fn a_wrong_command_line_is_explained() {
        for line in [
            "other",
            "connect host vm more",
            "connect host vm /unknown",
            "connect host vm -C",
            "connect host vm -C many",
            "connect host -G 1234",
            "connect host vm /credential name /user me",
            "connect host vm /password secret",
            "connect /edit",
            "connect /?",
        ] {
            assert!(matches!(start(line), Start::Explain(_)), "{line}");
        }
    }

    fn machine(name: &str, id: &str) -> VmSummary {
        VmSummary {
            name: name.to_owned(),
            id: id.to_owned(),
            ..VmSummary::default()
        }
    }

    #[test]
    fn an_identifier_has_precedence_over_a_name() {
        let machines = [machine("one", "A"), machine("two", "B"), machine("two", "C")];
        let target = |name: Option<&str>, id: Option<&str>| Target {
            machine: name.map(str::to_owned),
            id: id.map(str::to_owned),
            ..Target::default()
        };
        assert_eq!(find_machine(&target(None, None), &machines), Ok(None));
        assert_eq!(find_machine(&target(Some("ONE"), None), &machines), Ok(Some(0)));
        assert_eq!(find_machine(&target(Some("two"), Some("c")), &machines), Ok(Some(2)));
        // It was imported again, for example.
        assert_eq!(find_machine(&target(Some("one"), Some("D")), &machines), Ok(Some(0)));
        for missing in [
            target(Some("two"), None),
            target(Some("three"), None),
            target(None, Some("D")),
        ] {
            assert!(find_machine(&missing, &machines).is_err());
        }
    }

    #[test]
    fn a_server_is_in_the_list_once() {
        let saved = [
            ServerConnectionConfig::local(),
            ServerConnectionConfig::remote("hv01", "user", ""),
        ];
        let servers = known_servers(&saved, &["HV01".to_owned(), "hv02".to_owned(), "localhost".to_owned()]);
        let hosts: Vec<&str> = servers.iter().map(|server| server.host.as_str()).collect();
        assert_eq!(hosts, ["localhost", "hv01", "hv02"]);
        assert_eq!(find_server(&servers, "."), Some(0));
        assert_eq!(find_server(&servers, "hv02"), Some(2));
        assert_eq!(find_server(&servers, "hv03"), None);
    }
}
