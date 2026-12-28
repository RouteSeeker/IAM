# =====================================================================
#  IAM HOME LAB  -  DAY 0: build the company in Active Directory
#  Run on the domain controller, in PowerShell "Run as administrator".
#  Keep staff.csv in the same folder as this file.
#
#  It makes: 17 folders (OUs), 35 groups and 77 made-up staff.
#  It works in any domain, because it asks AD for the domain's name.
#
#  The idea and the group names come from Set-DummyAD by BottelAlexis (MIT):
#  https://github.com/BOAScripts/Set-DummyAD
# =====================================================================

# If something goes wrong, stop at once instead of building half a company
$ErrorActionPreference = "Stop"

$Domain = Get-ADDomain
$Root   = "OU=_ROOT,$($Domain.DistinguishedName)"
$Staff  = Import-Csv "$PSScriptRoot\staff.csv"

# Never touch a company that is already there
if (Get-ADOrganizationalUnit -Filter "Name -eq '_ROOT'") {
  throw "_ROOT already exists. This script only builds a new company."
}

# 1) The starting password. You choose it now, so it isn't written in any file.
$Password = Read-Host -AsSecureString "Starting password for all staff"
$Typed    = [pscredential]::new("check", $Password).GetNetworkCredential().Password
if ($Typed.Length -lt 12 -or $Typed -cnotmatch "[A-Z]" -or $Typed -cnotmatch "[a-z]" -or $Typed -notmatch "\d") {
  throw "Use at least 12 characters, with a capital, a small letter and a digit. Nothing was made. Run it again."
}

# 2) Departments and their short codes
$Codes = [ordered]@{
  Consultants = "CON"; Engineering = "ENG"; Finance = "FIN"; HR = "HR"
  ICT = "ICT"; Operation = "OPE"; Sales = "SAL"
}

# 3) The folders (OUs). Parents first, then what goes inside them.
function New-Folder($Name, $Path) {
  # Not protected against deleting, so you can remove _ROOT and start again
  New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $false
}
New-Folder "_ROOT" $Domain.DistinguishedName
foreach ($Name in "Computers", "Groups", "ServiceAccounts", "Users", "Users DISABLED") { New-Folder $Name $Root }
foreach ($Name in "Clients", "Servers") { New-Folder $Name "OU=Computers,$Root" }
foreach ($Name in "GGS", "DLGS")        { New-Folder $Name "OU=Groups,$Root" }
foreach ($Name in $Codes.Keys)          { New-Folder $Name "OU=Users,$Root" }

# 4) Five groups for each department
#    GGS  = groups of people        DLGS = groups that open a shared folder
foreach ($Code in $Codes.Values) {
  foreach ($End in "ALL", "Managers", "Users") {
    New-ADGroup -Name "GGS_${Code}_$End" -GroupScope Global -GroupCategory Security -Path "OU=GGS,OU=Groups,$Root"
  }
  foreach ($End in "Share_RO", "Share_RW") {
    New-ADGroup -Name "DLGS_${Code}_$End" -GroupScope DomainLocal -GroupCategory Security -Path "OU=DLGS,OU=Groups,$Root"
  }
  # Normal staff may read the department's folder, managers may also change it
  Add-ADGroupMember -Identity "DLGS_${Code}_Share_RO" -Members "GGS_${Code}_Users"
  Add-ADGroupMember -Identity "DLGS_${Code}_Share_RW" -Members "GGS_${Code}_Managers"
}

# 5) The staff. Managers first, because the others need to point at their manager.
$Managers  = $Staff | Where-Object { $_.JobTitle -like "*Manager" }
$Others    = $Staff | Where-Object { $_.JobTitle -notlike "*Manager" }
$ManagerOf = @{}
foreach ($m in $Managers) { $ManagerOf[$m.Department] = $m.Login }

foreach ($p in @($Managers) + @($Others)) {
  $Code = $Codes[$p.Department]
  $New = @{
    Name = "$($p.FirstName) $($p.LastName)"; DisplayName = "$($p.FirstName) $($p.LastName)"
    GivenName = $p.FirstName; Surname = $p.LastName
    SamAccountName = $p.Login
    UserPrincipalName = "$($p.Login)@$($Domain.DNSRoot)"; EmailAddress = "$($p.Login)@$($Domain.DNSRoot)"
    Department = $p.Department; Title = $p.JobTitle
    Office = $p.Office; OfficePhone = $p.Phone; Description = $p.Description
    Path = "OU=$($p.Department),OU=Users,$Root"
    AccountPassword = $Password; Enabled = $true
    PasswordNeverExpires = $true      # lab only: a real company doesn't do this for people
  }
  $Team = "Managers"
  if ($p.JobTitle -notlike "*Manager") { $New.Manager = $ManagerOf[$p.Department]; $Team = "Users" }
  New-ADUser @New
  Add-ADGroupMember -Identity "GGS_${Code}_ALL"   -Members $p.Login
  Add-ADGroupMember -Identity "GGS_${Code}_$Team" -Members $p.Login
}

# 6) Count what is really in AD now
"Folders: $(@(Get-ADOrganizationalUnit -SearchBase $Root -Filter *).Count)  (should be 17)"
"Groups:  $(@(Get-ADGroup -SearchBase $Root -Filter *).Count)  (should be 35)"
"Staff:   $(@(Get-ADUser -SearchBase $Root -Filter *).Count)  (should be 77)"