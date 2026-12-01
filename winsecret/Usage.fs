module Usage

open ColorPrint

/// <summary>
/// Show the usage message. The detail level is controlled by the focus parameter
/// </summary>
/// <param name="focus">
/// If an empty string: show an overview of the app and summaries of its subcommands.
/// If "*": also show details of all subcommands (triggered by passing '-h' on the commandline instead of a subcommand)
/// If a command name: Only show that subcommand's summary and details
/// </param>
let usage focus =
  let showSection section =
    focus = "" || focus = section || focus = "*"
  let showDetail section =
    focus = section || focus = "*"
  if showSection "" then
    cp "\foBrief general description of this application\f0."
    cp "   Optional: Some more details about the application."
    cp ""
  if showSection "set" then
    cp "\fowinsecret \fyset\f0 \fg-name \fcname\f0 [\fg-file \fcinput\f0] [\fg-scope \fcuser\f0|\fcmachine\f0]"
    cp "  Store a secret value into a file."
  if showDetail "set" then
    cp "  \fg-name \fcname\f0      Used to determine the file name."
    cp "  \fg-file \fcinput\f0     Read the secret to store from \fcinput\f0. If omitted, read it interactively."
    cp "  \fg-scope \fcuser\f0     Use the 'user' scope (default)"
    cp "  \fg-scope \fcmachine\f0  Use the 'machine' scope"
    cp ""
  if showSection "get" then
    cp "\fowinsecret \fyget\f0 \fg-name \fcname\f0 [\fg-o \fcoutputfile\f0] [\fg-scope \fcuser\f0|\fcmachine\f0]"
    cp "  (Description of the 'get' command TBD)"
  if showDetail "foo" then
    cp ""
  if showSection "" then
    cp "\fyCommon options\f0"
    cp "  \fg-v\f0   Be more verbose. Also affects details of crash messages."
    cp "  \fg-h\f0   Show help message."



