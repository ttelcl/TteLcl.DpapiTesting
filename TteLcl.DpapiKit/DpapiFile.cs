using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace TteLcl.DpapiKit;

/// <summary>
/// Stores or loads the content of a *.dpapi file (encrypted for the current windows user by DPAPI)
/// </summary>
/// <remarks>
/// The file format is custom for the library
/// </remarks>
public static class DpapiFile
{
#pragma warning disable CA1416
  /// <summary>
  /// Store the <paramref name="secretData"/> in a file named <paramref name="fileName"/>.
  /// If the file name is relative, its absolute path depends on <paramref name="defaultFolder"/> and
  /// <paramref name="scope"/>. The data is encrypted by DPAPI for the given <paramref name="scope"/>
  /// </summary>
  /// <param name="secretData"></param>
  /// <param name="fileName"></param>
  /// <param name="defaultFolder"></param>
  /// <param name="scope"></param>
  /// <returns>
  /// Returns the full path of the file that was written.
  /// </returns>
  public static string Store(
    byte[] secretData, string fileName, bool defaultFolder, DataProtectionScope scope = DataProtectionScope.CurrentUser)
  {
    var baseFolder = defaultFolder ? GetDefaultFolder(scope) : Environment.CurrentDirectory;
    var fullName = Path.Combine(baseFolder, fileName);
    // File header consists of:
    //   - the constant 'DPDT' (0x54445044) for user scope or 'dpdt' (0x74647064) for machine scope
    //   - the secret data length (as int)
    //   - the protected data length (as int)
    //   - 4 random bytes to act as extra entropy
    var salt = new byte[4];
    RandomNumberGenerator.Fill(salt);
    // use the entire file header as extra
    var protectedData = ProtectedData.Protect(secretData, salt, scope);
    var tmpName = fullName + ".tmp";
    var signature =
      scope switch {
        DataProtectionScope.CurrentUser => 0x54445044,
        DataProtectionScope.LocalMachine => 0x74647064,
        _ => throw new NotSupportedException($"Unrecognized scope '{scope}'")
      };
    using(var file = File.Create(tmpName))
    {
      var intbuffer = new byte[4];
      BinaryPrimitives.WriteInt32LittleEndian(intbuffer, signature);
      file.Write(intbuffer);
      BinaryPrimitives.WriteInt32LittleEndian(intbuffer, secretData.Length);
      file.Write(intbuffer);
      BinaryPrimitives.WriteInt32LittleEndian(intbuffer, protectedData.Length);
      file.Write(intbuffer);
      file.Write(salt);
      file.Write(protectedData);
    }
    if(File.Exists(fullName))
    {
      var bakName = fullName + ".bak";
      File.Replace(tmpName, fullName, bakName);
    }
    else
    {
      File.Move(tmpName, fullName);
    }
    return fullName;
  }

  /// <summary>
  /// Store the <paramref name="secretString"/> in a file named <paramref name="fileName"/> as UTF8.
  /// If the file name is relative, its absolute path depends on <paramref name="defaultFolder"/> and
  /// <paramref name="scope"/>. The data is encrypted by DPAPI for the given <paramref name="scope"/>
  /// </summary>
  /// <param name="secretString"></param>
  /// <param name="fileName"></param>
  /// <param name="defaultFolder"></param>
  /// <param name="scope"></param>
  /// <returns></returns>
  public static string Store(string secretString, string fileName, bool defaultFolder, DataProtectionScope scope = DataProtectionScope.CurrentUser)
  {
    var buffer = Encoding.UTF8.GetBytes(secretString);
    try
    {
      return Store(buffer, fileName, defaultFolder, scope);
    }
    finally
    {
      Array.Clear(buffer);
    }
  }

  /// <summary>
  /// Load the secret bytes from <paramref name="fileName"/>
  /// </summary>
  /// <param name="fileName"></param>
  /// <param name="defaultFolder"></param>
  /// <param name="scope"></param>
  /// <returns></returns>
  /// <exception cref="NotSupportedException"></exception>
  /// <exception cref="FileNotFoundException"></exception>
  /// <exception cref="InvalidDataException"></exception>
  public static byte[] LoadBytes(string fileName, bool defaultFolder, DataProtectionScope scope = DataProtectionScope.CurrentUser)
  {
    var baseFolder = defaultFolder ? GetDefaultFolder(scope) : Environment.CurrentDirectory;
    var fullName = Path.Combine(baseFolder, fileName);
    if(!File.Exists(fullName))
    {
      throw new FileNotFoundException("File not found", fullName);
    }
    var expectedSignature =
      scope switch {
        DataProtectionScope.CurrentUser => 0x54445044,
        DataProtectionScope.LocalMachine => 0x74647064,
        _ => throw new NotSupportedException($"Unrecognized scope '{scope}'")
      };
    var intbuffer = new byte[4];
    using(var file = File.OpenRead(fullName))
    {
      file.ReadExactly(intbuffer);
      if(expectedSignature != BinaryPrimitives.ReadInt32LittleEndian(intbuffer))
      {
        throw new InvalidDataException(
          $"File signature in '{fullName}' does not match the expectation for scope '{scope}'");
      }
      file.ReadExactly(intbuffer);
      var secretLength = BinaryPrimitives.ReadInt32LittleEndian(intbuffer);
      file.ReadExactly(intbuffer);
      var protectedLength = BinaryPrimitives.ReadInt32LittleEndian(intbuffer);
      file.ReadExactly(intbuffer); // now contains salt
      if(secretLength < 0 || secretLength > 0x100000)
      {
        throw new InvalidDataException(
          $"invalid expected data length '{secretLength}'");
      }
      if(protectedLength < 0 || protectedLength > 0x100000)
      {
        throw new InvalidDataException(
          $"invalid data wrapper length '{protectedLength}'");
      }
      var expectedLength = 16 + protectedLength;
      if(file.Length != expectedLength)
      {
        throw new InvalidDataException(
          $"file length {file.Length} does not match file header in '{fullName}'. Expecting {expectedLength} (16 + {protectedLength}; data length = '{secretLength}')");
      }
      var protectedData = new byte[protectedLength];
      try
      {
        file.ReadExactly(protectedData);
        var secretBytes = ProtectedData.Unprotect(protectedData, intbuffer, scope);
        return secretBytes;
      }
      finally
      {
        Array.Clear(protectedData);
      }
    }
  }

  /// <summary>
  /// Get the 'secret' string from <paramref name="fileName"/>.
  /// </summary>
  /// <param name="fileName"></param>
  /// <param name="defaultFolder"></param>
  /// <param name="scope"></param>
  /// <returns></returns>
  public static string LoadString(
    string fileName, bool defaultFolder, DataProtectionScope scope = DataProtectionScope.CurrentUser)
  {
    byte[]? buffer = null;
    try
    {
      buffer = LoadBytes(fileName, defaultFolder, scope);
      return Encoding.UTF8.GetString(buffer);
    }
    finally
    {
      if(buffer != null)
      {
        Array.Clear(buffer);
      }
    }
  }

  /// <summary>
  /// Construct the name of the default folder for the given <paramref name="scope"/> and ensure it exists
  /// </summary>
  /// <param name="scope"></param>
  /// <returns></returns>
  /// <exception cref="NotSupportedException"></exception>
  public static string GetDefaultFolder(DataProtectionScope scope = DataProtectionScope.CurrentUser)
  {
    var defaulFolder =
      scope switch {
      DataProtectionScope.CurrentUser =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ".dp"),
      DataProtectionScope.LocalMachine =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ".dp"),
      _ => throw new NotSupportedException($"Unrecognized scope '{scope}'")
      };
    if(!Directory.Exists(defaulFolder))
    {
      Directory.CreateDirectory(defaulFolder);
    }
    return defaulFolder;
  }

#pragma warning restore CA1416

}
