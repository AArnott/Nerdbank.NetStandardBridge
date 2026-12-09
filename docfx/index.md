# Overview

A reference + facade library to bring additional types to .NET Standard.

Install it from NuGet:

[![NuGet package](https://img.shields.io/nuget/v/Nerdbank.NetStandardBridge.svg)](https://www.nuget.org/packages/Nerdbank.NetStandardBridge)

```console
dotnet add package Nerdbank.NetStandardBridge
```

## Highlights

- Defines `ImportedFromTypeLibAttribute` and `TypeLibVersionAttribute` for .NET Standard 2.0, forwarded to the runtime types where they already exist.
- `NetFrameworkAssemblyResolver` emulates .NET Framework assembly loading, including probing paths, codebase paths, and binding redirects, for apps moving to .NET.

See [Features](docs/features.md) for the full list.

## Getting started

[Get started](docs/getting-started.md) with installation and a first example.
