module AppGet

open System
open System.IO
open System.Security.Cryptography
open System.Text

open TteLcl.DpapiKit

open ColorPrint
open CommonTools

type private DpapiScope =
  | User
  | Machine

type private Options = {
  Name: string
  Scope: DpapiScope
  OutputFile: string option
}

let private parseArgs args =
  let rec parseMore o args =
    match args with
    | "-v" :: rest ->
      verbose <- true
      rest |> parseMore o
    | "--help" :: _ 
    | "-h" :: _ ->
      None
    | "-name" :: name :: rest ->
      if name.IndexOfAny([|'\\'; '/'; ':'; '?'; '*'|]) >= 0 || String.IsNullOrEmpty(name) then
        cp $"\fo'\fy{name}\fo' is not valid for use as a secret name"
        None
      else
        rest |> parseMore {o with Name = name}
    | "-o" :: outputFile :: rest ->
      rest |> parseMore {o with OutputFile = outputFile |> Some}
    | "-scope" :: "user" :: rest ->
      rest |> parseMore {o with Scope = DpapiScope.User}
    | "-user" :: rest ->
      rest |> parseMore {o with Scope = DpapiScope.User}
    | "-scope" :: "machine" :: rest ->
      rest |> parseMore {o with Scope = DpapiScope.Machine}
    | "-machine" :: rest ->
      rest |> parseMore {o with Scope = DpapiScope.Machine}
    | "-scope" :: scope :: _ ->
      cp $"\foUnrecognized scope \f0'\fc{scope}\f0'"
      None    
    | [] ->
      if o.Name |> String.IsNullOrEmpty then
        cp "\foMissing \fg-name\fo argument\f0."
        None
      else
        o |> Some
    | x :: _ ->
      cp $"\foUnrecognized argument \f0'\fy{x}\f0'"
      None
  args |> parseMore {
    Name = null
    Scope = DpapiScope.User
    OutputFile = None
  }

// The actual command execution, taking the parsed Options as argument
let private runGet o =
  let scope =
    match o.Scope with
    | User -> DataProtectionScope.CurrentUser
    | Machine -> DataProtectionScope.LocalMachine
  let shortname = $"{o.Name}.dpapi"
  let bytes = DpapiFile.LoadBytes(shortname, true, scope)
  try
    match o.OutputFile with
    | Some(filename) ->
      cp $"Saving '\fc{filename}\f0'"
      File.WriteAllBytes(filename, bytes);
    | None ->
      let text = Encoding.UTF8.GetString(bytes)
      cp $"{text}"
  finally
    Array.Clear(bytes)
  0

// The entry point of this subcommand. Return 0 on success, or 1 on failure.
// "args" is a list of strings
let run args =
  let oo = args |> parseArgs
  match oo with
  | None ->
    cp ""
    Usage.usage "get"
    1
  | Some o ->
    o |> runGet
