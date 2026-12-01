module AppSet

open System
open System.IO
open System.Security.Cryptography;

open TteLcl.DpapiKit

open ColorPrint
open CommonTools

type private DpapiScope =
  | User
  | Machine

type private Options = {
  Name: string
  Scope: DpapiScope
  InputFile: string option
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
    | "-file" :: outputFile :: rest ->
      rest |> parseMore {o with InputFile = outputFile |> Some}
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
    InputFile = None
  }

// The actual command execution, taking the parsed Options as argument
let private runSet o =
  let scope =
    match o.Scope with
    | User -> DataProtectionScope.CurrentUser
    | Machine -> DataProtectionScope.LocalMachine
  let shortname = $"{o.Name}.dpapi"
  let secretText =
    match o.InputFile with
    | Some(inputName) ->
      File.ReadAllText(inputName)
    | None ->
      cp "\fyPlease enter the text to store\f0 (or an empty line to abort)."
      Console.ReadLine()
  if secretText |> String.IsNullOrEmpty then
    cp "\foContent to store is empty. Aborting\f0."
    1
  else
    let fullName = DpapiFile.Store(secretText, shortname, true, scope)
    cp $"Stored secret into \fg{fullName}\f0"
    0

// The entry point of this subcommand. Return 0 on success, or 1 on failure.
// "args" is a list of strings
let run args =
  let oo = args |> parseArgs
  match oo with
  | None ->
    cp ""
    Usage.usage "set"
    1
  | Some o ->
    o |> runSet
