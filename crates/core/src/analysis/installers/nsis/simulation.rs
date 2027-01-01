use std::collections::BTreeSet;

use indexmap::IndexSet;
use tracing::{debug, warn};

use super::{
    NsisError,
    entry::{Entry, EntryError, plugins::Commands},
    header::Header,
    state::{MAX_EXECUTED_ENTRIES, NsisState},
};

/// The maximum number of times that a script is simulated again with different exit codes.
const MAX_RETRIES: usize = 32;

/// The maximum number of entries that can be executed before a script is no longer simulated again.
/// An infinite loop takes a while to simulate, and exit codes might not be able to end it.
const MAX_TOTAL_ENTRIES: usize = MAX_EXECUTED_ENTRIES * 8;

/// The result of simulating an installer's script.
pub struct Simulation<'data> {
    pub state: NsisState<'data>,
    /// The errors that stopped a callback or section.
    pub errors: Vec<EntryError>,
    /// Whether the installer quit without registering the app, after running a command.
    quit_early: bool,
    pub download_interrupted: bool,
    pub unmodeled_initialization_abort: bool,
}

impl<'data> Simulation<'data> {
    /// Simulates an installer's script.
    ///
    /// Commands that the script runs aren't actually run, so their exit codes aren't known. They
    /// are all assumed to succeed at first, but this can cause the installer to stop early. For
    /// example, a command that searches for a running process succeeds if the app is already
    /// running.
    ///
    /// If the installer stops early, its script is simulated again with a different command failing
    /// each time, and then with several of them failing.
    pub fn new(
        data: &'data [u8],
        header: &Header,
        initial: NsisState<'data>,
        restart: impl Fn() -> Result<NsisState<'data>, NsisError>,
    ) -> Result<Self, NsisError> {
        Self::with_max_entries(data, header, initial, restart, MAX_TOTAL_ENTRIES)
    }

    fn with_max_entries(
        data: &'data [u8],
        header: &Header,
        initial: NsisState<'data>,
        restart: impl Fn() -> Result<NsisState<'data>, NsisError>,
        max_entries: usize,
    ) -> Result<Self, NsisError> {
        let flags = initial.exec_flags;
        let caller = initial.mock_caller.clone();
        let mut best = Self::run(data, header, initial);
        if best.is_complete() || best.state.commands.is_empty() {
            return Ok(best);
        }
        let mut retries = IndexSet::<BTreeSet<String>>::new();
        retries.extend(best.state.commands.retries().take(MAX_RETRIES));

        let mut executed_entries = best.state.executed_entries;
        let mut index = 0;
        while !best.is_complete()
            && executed_entries < max_entries
            && let Some(failing) = retries.get_index(index)
        {
            debug!(?failing, "Simulating again with failing commands");
            let mut state = restart()?;
            state.exec_flags = flags;
            state.mock_caller.clone_from(&caller);
            state.commands = Commands::with_failing(failing.clone());
            let simulation = Self::run(data, header, state);

            retries.extend(simulation.state.commands.retries().take(MAX_RETRIES));
            retries.truncate(MAX_RETRIES);
            executed_entries += simulation.state.executed_entries;
            index += 1;

            if simulation.progress() > best.progress() {
                best = simulation;
            }
        }

        Ok(best)
    }

    fn run(data: &[u8], header: &Header, mut state: NsisState<'data>) -> Self {
        enum Outcome {
            Ready,
            Success,
            Failed,
            Quit,
            Incomplete,
        }

        let mut errors = Vec::new();
        let mut outcome = Outcome::Ready;
        let mut download_interrupted = false;
        let mut unmodeled_initialization_abort = false;

        // Abort/Quit in .onInit prevents installation. Interpreter failures also
        // cannot justify registry writes from sections that were never reached.
        if header.code_on_init() != -1 {
            debug!("Simulating code execution for .onInit callback");
            match state.execute_code_segment(header.code_on_init()) {
                Ok(Entry::Quit) => {
                    warn!(
                        "Installer quit during initialization; installation sections were not reached"
                    );
                    outcome = Outcome::Quit;
                }
                Err(invalid_entry) => {
                    download_interrupted =
                        matches!(invalid_entry, EntryError::UnsupportedPlugin { .. });
                    unmodeled_initialization_abort =
                        invalid_entry.is_abort() && state.unmodeled_plugin_called;
                    errors.push(invalid_entry);
                    outcome = Outcome::Incomplete;
                }
                _ => {}
            }
        }

        for (index, section) in header.blocks().sections(data).enumerate() {
            if !matches!(outcome, Outcome::Ready) {
                break;
            }
            if state
                .section_flags
                .get(index)
                .is_none_or(|flags| flags & 1 == 0)
            {
                continue;
            }
            debug!(
                r#"Simulating code execution for section {index} "{}""#,
                state.get_string(section.name_offset())
            );
            match state.execute_code_segment(section.code_offset()) {
                Ok(Entry::Quit) => {
                    warn!(
                        index,
                        "Installer quit during section execution; later sections were not reached"
                    );
                    outcome = Outcome::Quit;
                }
                Err(invalid_entry) => {
                    download_interrupted =
                        matches!(invalid_entry, EntryError::UnsupportedPlugin { .. });
                    outcome = if matches!(
                        invalid_entry,
                        EntryError::Abort { .. } | EntryError::Execute
                    ) {
                        Outcome::Failed
                    } else {
                        Outcome::Incomplete
                    };
                    errors.push(invalid_entry);
                }
                _ => {}
            }
        }

        if matches!(outcome, Outcome::Ready) {
            outcome = Outcome::Success;
        }
        let quit_early = matches!(outcome, Outcome::Quit)
            && state.registry.display_name().is_none()
            && !state.commands.is_empty();
        let callback = match outcome {
            Outcome::Success => header.code_on_inst_success(),
            Outcome::Failed => header.code_on_inst_failed(),
            _ => -1,
        };
        if callback != -1 {
            debug!(callback, "Simulating installation outcome callback");
            match state.execute_code_segment(callback) {
                Err(EntryError::Abort { .. }) | Ok(..) => {}
                Err(invalid_entry) => errors.push(invalid_entry),
            }
        }

        Self {
            state,
            errors,
            quit_early,
            download_interrupted,
            unmodeled_initialization_abort,
        }
    }

    /// Returns whether the installer registered the app, and whether it didn't stop early.
    fn progress(&self) -> (bool, bool) {
        (
            self.state.registry.display_name().is_some(),
            self.errors.is_empty() && !self.quit_early,
        )
    }

    /// Returns `true` if the installer registered the app without stopping early.
    fn is_complete(&self) -> bool {
        self.progress() == (true, true)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, thread};

    use rstest::rstest;

    use super::{MAX_RETRIES, Simulation};
    use crate::analysis::installers::nsis::{
        entry::EntryError,
        header::{Compression, Header},
        registry::Registry,
        state::NsisState,
        test_installer::TestInstaller,
    };

    fn simulate<T>(installer: &TestInstaller, check: impl FnOnce(&Simulation) -> T) -> T {
        let data = installer.header();
        let header = Header::read_from(&data, false).unwrap();
        let restart = || NsisState::new(&data, &header, None, &|_| unreachable!(), false);
        check(&Simulation::new(&data, &header, restart().unwrap(), restart).unwrap())
    }

    /// Runs a command and aborts if it doesn't have the exit code.
    fn check_command(installer: &mut TestInstaller, command: &str, exit_code: &str) {
        installer.push(command);
        installer.call_plugin("nsExec.dll", "Exec");
        installer.pop_to_0();
        installer.abort_unless_0_equals(exit_code);
    }

    /// Runs a command and quits if it has the exit code.
    fn quit_if_command_returns(installer: &mut TestInstaller, command: &str, exit_code: &str) {
        installer.push(command);
        installer.call_plugin("nsExec.dll", "Exec");
        installer.pop_to_0();
        installer.skip_next_entry_unless_0_equals(exit_code);
        installer.quit();
    }

    fn has_publisher(simulation: &Simulation) -> bool {
        simulation
            .state
            .registry
            .uninstall_entries()
            .any(|(_, _, values)| Registry::uninstall_value(values, "Publisher").is_some())
    }

    /// Errors from simulations with the wrong exit codes would otherwise be shown to the user.
    #[rstest]
    #[case::succeeds("0")]
    #[case::fails("1")]
    fn only_has_errors_from_best_simulation(#[case] exit_code: &str) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        check_command(&mut installer, "setup.exe", exit_code);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        assert_eq!(simulate(&installer, |best| best.errors.clone()), []);
    }

    #[test]
    fn continues_after_registering_app() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);
        check_command(&mut installer, "setup.exe", "1");
        installer.write_registry_string("Publisher", "Test");

        assert!(simulate(&installer, has_publisher));
    }

    /// Rerun initialization before allowing sections to register the app.
    #[test]
    fn retries_if_on_init_quits() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);
        installer.start_on_init();
        quit_if_command_returns(&mut installer, "tasklist.exe", "0");
        installer.write_registry_string("Publisher", "Test");

        assert!(simulate(&installer, has_publisher));
    }

    #[test]
    fn retries_if_called_function_quits() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);
        let function = installer.start_function();
        quit_if_command_returns(&mut installer, "tasklist.exe", "0");
        installer.write_registry_string("Publisher", "Test");
        installer.start_on_init();
        installer.call(function);

        assert!(simulate(&installer, has_publisher));
    }

    /// A quit with no alternative command outcome stops installation.
    #[test]
    fn stops_after_called_function_quits_without_commands() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        let function = installer.start_function();
        installer.quit();
        installer.start_on_init();
        installer.call(function);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        simulate(&installer, |best| {
            assert!(best.state.registry.display_name().is_none());
        });
    }

    /// Exit codes can't change whether `.onInit` quits if it doesn't run any commands.
    #[test]
    fn does_not_retry_if_on_init_quits_without_running_commands() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.push("setup.exe");
        installer.call_plugin("nsExec.dll", "Exec");
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);
        installer.start_on_init();
        installer.quit();

        simulate(&installer, |best| {
            assert!(best.state.registry.display_name().is_none());
        });
    }

    #[test]
    fn retries_if_section_quits_without_registering_app() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        quit_if_command_returns(&mut installer, "tasklist.exe", "0");
        installer.write_registry_string("Publisher", "Test");

        assert!(simulate(&installer, has_publisher));
    }

    /// Quitting isn't an error, but it isn't better than getting further and aborting.
    #[test]
    fn aborting_simulation_is_not_replaced_by_one_that_quits() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        quit_if_command_returns(&mut installer, "setup.exe", "1");
        installer.write_registry_string("Publisher", "Test");
        installer.abort();

        assert!(simulate(&installer, has_publisher));
    }

    /// An installer can quit once it has finished, which would otherwise be retried until it fails.
    #[test]
    fn does_not_retry_if_section_quits_after_registering_app() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);
        quit_if_command_returns(&mut installer, "setup.exe", "0");
        installer.write_registry_string("Publisher", "Test");

        assert!(!simulate(&installer, has_publisher));
    }

    /// A function can check for a running app again until it is closed.
    #[test]
    fn retries_if_function_keeps_calling_itself() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.push("tasklist.exe");
        installer.call_plugin("nsExec.dll", "Exec");
        installer.pop_to_0();
        installer.skip_next_entry_unless_0_equals("0");
        installer.call_section();
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        assert_eq!(simulate(&installer, |best| best.errors.clone()), []);
    }

    /// A script can wait in a loop for an app to be closed. If the entries of the function weren't
    /// counted, the loop would execute too many for the script to be simulated again.
    #[test]
    fn retries_if_loop_keeps_calling_function() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        let function = installer.start_function();
        for _ in 0..30 {
            installer.pop_to_0();
        }
        installer.push("tasklist.exe");
        installer.call_plugin("nsExec.dll", "Exec");
        installer.pop_to_0();
        let start = installer.start_on_init();
        installer.call(function);
        installer.skip_next_entry_unless_0_equals("0");
        installer.go_to(start);
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        simulate(&installer, |best| assert!(best.is_complete()));
    }

    /// The main thread has a stack of 1 MiB on Windows, which is smaller than that of a test.
    #[test]
    fn function_that_always_calls_itself_is_an_infinite_loop() {
        let simulate = || {
            let mut installer = TestInstaller::new(Compression::Zlib, false);
            installer.call_section();
            simulate(&installer, |best| best.errors.clone())
        };
        let thread = thread::Builder::new().stack_size(1 << 19);

        assert_eq!(
            thread.spawn(simulate).unwrap().join().unwrap(),
            [EntryError::InfiniteLoop]
        );
    }

    #[test]
    fn functions_can_call_each_other() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        let mut function = installer.start_function();
        for _ in 0..100 {
            let caller = installer.start_function();
            installer.call(function);
            function = caller;
        }
        installer.start_on_init();
        installer.call(function);

        assert_eq!(simulate(&installer, |best| best.errors.clone()), []);
    }

    #[test]
    fn function_can_be_called_repeatedly() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        installer.start_on_init();
        for _ in 0..1000 {
            installer.call_section();
        }

        assert_eq!(simulate(&installer, |best| best.errors.clone()), []);
    }

    /// Only the commands that have to fail should, as others can change what is installed.
    #[test]
    fn fewest_commands_fail() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        for command in ["first.exe", "second.exe"] {
            installer.push(command);
            installer.call_plugin("nsExec.dll", "Exec");
        }
        installer.pop_to_0();
        installer.pop_to_0();
        installer.abort_unless_0_equals("1");
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        simulate(&installer, |best| {
            assert!(best.is_complete());
            // The second command succeeded, so it is the only one that could also fail
            assert!(best.state.commands.retries().eq([BTreeSet::from([
                String::from("first.exe"),
                String::from("second.exe"),
            ])]));
        });
    }

    /// The first simulation executes 5 entries before it aborts.
    #[rstest]
    #[case::reached(5, false)]
    #[case::not_reached(6, true)]
    fn stops_retrying_after_executing_max_entries(
        #[case] max_entries: usize,
        #[case] expected: bool,
    ) {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        check_command(&mut installer, "setup.exe", "1");
        installer.write_registry_string("DisplayName", TestInstaller::APP_NAME);

        let data = installer.header();
        let header = Header::read_from(&data, false).unwrap();
        let restart = || NsisState::new(&data, &header, None, &|_| unreachable!(), false);
        let simulation =
            Simulation::with_max_entries(&data, &header, restart().unwrap(), restart, max_entries)
                .unwrap();

        assert_eq!(simulation.is_complete(), expected);
    }

    #[test]
    fn uses_first_simulation_if_none_register_app() {
        let mut installer = TestInstaller::new(Compression::Zlib, false);
        for index in 0..MAX_RETRIES * 2 {
            installer.push(&format!("{index}.exe"));
            installer.call_plugin("nsExec.dll", "Exec");
        }
        installer.pop_to_0();
        installer.abort_unless_0_equals("unknown");

        simulate(&installer, |best| {
            assert!(best.errors.iter().all(EntryError::is_abort));
            assert_eq!(best.errors.len(), 1);
            assert!(
                best.state
                    .stack
                    .iter()
                    .all(|code| code.to_string_lossy() == "0")
            );
        });
    }
}
