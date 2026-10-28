# Putting the data where only the middleman can reach it

The middleman can only protect data that requesters cannot reach some other way. An AI agent running
in Claude Code has its own file and shell tools. If the database file sits in a folder the AI can read,
the AI could open it directly and skip the gate entirely.

The fix is ordinary operating-system permissions: run the middleman as its own Windows account, and let
only that account read the data. These steps are manual for now. Version 3 plans a setup script.

## Steps

Run these in an administrator PowerShell window. Replace the paths with your own.

1. **Create a dedicated local account** with a long random password. It does not need to log in.

   ```powershell
   $pw = Read-Host -AsSecureString "Password for the middleman account"
   New-LocalUser -Name "middleman-svc" -Password $pw -Description "Runs the middleman" -PasswordNeverExpires
   ```

2. **Move the data into its own folder** and give only that account and administrators access.

   ```powershell
   New-Item -ItemType Directory C:\MiddlemanData
   icacls C:\MiddlemanData /inheritance:r
   icacls C:\MiddlemanData /grant:r "middleman-svc:(OI)(CI)M" "Administrators:(OI)(CI)F"
   ```

   Put the database, the files and CSV folders, the audit log and the rules file in there.

3. **Run the network door as that account.** The simplest route is a scheduled task that starts at boot:

   ```powershell
   $action = New-ScheduledTaskAction -Execute "C:\MiddlemanData\middleman.exe" -Argument "http C:\MiddlemanData\shop.rules"
   $trigger = New-ScheduledTaskTrigger -AtStartup
   Register-ScheduledTask -TaskName "middleman" -Action $action -Trigger $trigger -User "middleman-svc" -Password "<the password>"
   ```

4. **Connect your normal account through the door,** never through the files. Apps use the network door
   at 127.0.0.1. For an AI agent, give it a requester whose `transports` is `http` and connect it through
   an MCP-to-HTTP bridge, or run the MCP server under the service account.

5. **Check it.** From your normal account, this should fail with "access denied":

   ```powershell
   Get-Content C:\MiddlemanData\shop.db -TotalCount 1
   ```

## What this protects and what it does not

- **Protects** the data from anything running as your normal account, including AI tools.
- **Does not protect** against an administrator, or against malware that has already taken over the
  machine. Those need disk encryption and the usual system hardening.
- **Keys still matter.** Anyone holding a requester's key can do what that requester may do. Keep keys
  out of shared folders and out of chat logs.
