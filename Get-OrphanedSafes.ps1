###########################################################################
#
# NAME: Get-OrphanedSafes
#
# AUTHOR:  Mike Brook<mike.brook@cyberark.com>
#
# COMMENT: 
# Script will attempt to check which safes are fully manageable, segregated managealbe, and lastly orphan (meaning no way to access or manage the safe).
#
#
###########################################################################
param(
    [ValidateScript({
        If(![string]::IsNullOrEmpty($_)) {
            $isValid = ($_ -like "*.privilegecloud.cyberark.cloud*") -or ($_ -like "*.cyberark.cloud*") -or ($_ -like "*.privilegecloud.cyberark.com*") -or ($_ -like "*.cyberark.com*")
            if (-not $isValid) {
                throw "Invalid URL format. Please specify a valid Privilege Cloud tenant URL (e.g.https://<subdomain>.cyberark.cloud)."
            }
            $true
        }
        Else {
            $true
        }
    })]
    [Parameter(Mandatory = $true, HelpMessage = "Specify the URL of the Privilege Cloud tenant (e.g., https://<subdomain>.cyberark.cloud)")]
    [string]$PortalURL,
    [Parameter(Mandatory = $true, HelpMessage = "Specify a User that has at minimum Audit permissions.")]
    [PSCredential]$Credentials,
    [Parameter(Mandatory = $false, HelpMessage = "Enter a file path for bulk safes")]
    [ValidateScript( { Test-Path -Path $_ -PathType Leaf -IsValid })]
    [ValidatePattern('\.(csv|txt)$')]
    [Alias("File")]
    [String]$SafesFromFile,
    [Parameter(Mandatory = $False)]
    [ValidateSet("cyberark","identity")]
    [string]$ForceAuthType,
    [Parameter(Mandatory = $False, HelpMessage = "Specify the execution mode: BasicAudit or ComprehensiveAudit.")]
    [ValidateSet("BasicAudit","ComprehensiveAudit")]
    [string]$ExecutionMode
)


# Modules
$mainModule = "Import_AllModules.psm1"

$modulePaths = @(
"..\\PS-Modules\\$mainModule",
"..\\..\\PS-Modules\\$mainModule",
".\\PS-Modules\\$mainModule", 
".\\$mainModule"
"..\\$mainModule"
".\\..\\$mainModule"
"..\\..\\$mainModule"
)

foreach ($modulePath in $modulePaths) {

    if (Test-Path $modulePath) {
        try {
            Import-Module $modulePath -ErrorAction Stop -DisableNameChecking -Force
        } catch {
            Write-Host "Failed to import module from $modulePath. Error: $_"
            Write-Host "check that you copied the PS-Modules folder correctly."
            Pause
            Exit
        }
     }
}

$ScriptLocation = Split-Path -Parent $MyInvocation.MyCommand.Path
$global:LOG_FILE_PATH = "$ScriptLocation\_Get-OrphanedSafes.log"

[int]$scriptVersion = 3

# PS Window title
$Host.UI.RawUI.WindowTitle = "Privilege Cloud Get OrphanedSafes Script"

## Force Output to be UTF8 (for OS with different languages)
$OutputEncoding = [Console]::InputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding

# Minimal permissions required to fully control a safe, ("Manage safe" or "Manage Safe Members" is not enough unfortunately).
$global:SafePermissionsMinimum = @(
    "useAccounts",
    "retrieveAccounts",
    "listAccounts",
    "addAccounts",
    "updateAccountContent",
    "updateAccountProperties",
    "initiateCPMAccountManagementOperations",
    "specifyNextAccountContent",
    "renameAccounts",
    "deleteAccounts",
    "unlockAccounts",
    "manageSafe",
    "manageSafeMembers",
    "viewAuditLog",
    "viewSafeMembers",
    "accessWithoutConfirmation"
)


# Builtin safes to exclude
$excludeBuiltInSafes = @(
    'Notification Engine',
    'Pictures',
    'System',
    'VaultInternal',
    'Telemetry_Config',
    'SharedAuth_Internal',
    'AccountsFeedADAccounts',
    'AccountsFeedDiscoveryLogs',
    'PasswordManager Safe',
    'PasswordManagerShared Safe',
    'PasswordManager_Pending',
    'PasswordManagerTemp',
    'PVWAConfig',
    'PVWAUserPrefs',
    'PVWATicketingSystem',
    'PVWAPrivateUserPrefs',
    'PVWAReports',
    'PVWATaskDefinitions',
    'PVWAPublicData',
    'PSMSessions',
    'PSMLiveSessions',
    'PSMUnmanagedSessionAccounts',
    'PSMNotifications',
    'PSMUniversalConnectors',
    'PSMPConf',
    'PSMPLiveSessions',
    'PSMPADBUserProfile',
    'PSMPADBridgeCustom',
    'PSMPADBridgeConf',
    'AppProviderCacheSafe',
    'TelemetryConfig'
)

$excludeBuiltInUsers = @(
    'Master',
    'Batch',
    'Backup Users',
    'Operators',
    'Notification Engines',
    'PSMAppUsers',
    'DR Users',
    'CyberarkAccountsIntegration',
    'Auditors'
)

$global:SafeManagerPermissions = @(
    "listAccounts", "addAccounts", "updateAccountContent", "updateAccountProperties",
    "initiateCPMAccountManagementOperations", "renameAccounts",
    "deleteAccounts", "unlockAccounts", "manageSafe", "manageSafeMembers", "viewSafeMembers"
)

$global:EndUserPermissions = @(
    "useAccounts", "retrieveAccounts", "listAccounts"
)

Function New-SafeCsvRow {
    param(
        [Parameter(Mandatory = $false)]
        $Owner,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$SafeValue
    )

    [PSCustomObject]@{
        Safe = $SafeValue
        memberName = if ($null -ne $Owner) { $Owner.memberName -join ', ' } else { '' }
        memberType = if ($null -ne $Owner) { $Owner.memberType -join ', ' } else { '' }
        useAccounts = if ($null -ne $Owner) { $Owner.permissions.useAccounts -join ', ' } else { '' }
        retrieveAccounts = if ($null -ne $Owner) { $Owner.permissions.retrieveAccounts -join ', ' } else { '' }
        listAccounts = if ($null -ne $Owner) { $Owner.permissions.listAccounts -join ', ' } else { '' }
        addAccounts = if ($null -ne $Owner) { $Owner.permissions.addAccounts -join ', ' } else { '' }
        updateAccountContent = if ($null -ne $Owner) { $Owner.permissions.updateAccountContent -join ', ' } else { '' }
        updateAccountProperties = if ($null -ne $Owner) { $Owner.permissions.updateAccountProperties -join ', ' } else { '' }
        initiateCPMAccountManagementOperations = if ($null -ne $Owner) { $Owner.permissions.initiateCPMAccountManagementOperations -join ', ' } else { '' }
        specifyNextAccountContent = if ($null -ne $Owner) { $Owner.permissions.specifyNextAccountContent -join ', ' } else { '' }
        renameAccounts = if ($null -ne $Owner) { $Owner.permissions.renameAccounts -join ', ' } else { '' }
        deleteAccounts = if ($null -ne $Owner) { $Owner.permissions.deleteAccounts -join ', ' } else { '' }
        unlockAccounts = if ($null -ne $Owner) { $Owner.permissions.unlockAccounts -join ', ' } else { '' }
        manageSafe = if ($null -ne $Owner) { $Owner.permissions.manageSafe -join ', ' } else { '' }
        manageSafeMembers = if ($null -ne $Owner) { $Owner.permissions.manageSafeMembers -join ', ' } else { '' }
        backupSafe = if ($null -ne $Owner) { $Owner.permissions.backupSafe -join ', ' } else { '' }
        viewAuditLog = if ($null -ne $Owner) { $Owner.permissions.viewAuditLog -join ', ' } else { '' }
        viewSafeMembers = if ($null -ne $Owner) { $Owner.permissions.viewSafeMembers -join ', ' } else { '' }
        accessWithoutConfirmation = if ($null -ne $Owner) { $Owner.permissions.accessWithoutConfirmation -join ', ' } else { '' }
        createFolders = if ($null -ne $Owner) { $Owner.permissions.createFolders -join ', ' } else { '' }
        deleteFolders = if ($null -ne $Owner) { $Owner.permissions.deleteFolders -join ', ' } else { '' }
        moveAccountsAndFolders = if ($null -ne $Owner) { $Owner.permissions.moveAccountsAndFolders -join ', ' } else { '' }
        requestsAuthorizationLevel1 = if ($null -ne $Owner) { $Owner.permissions.requestsAuthorizationLevel1 -join ', ' } else { '' }
        requestsAuthorizationLevel2 = if ($null -ne $Owner) { $Owner.permissions.requestsAuthorizationLevel2 -join ', ' } else { '' }
    }
}

Function Export-SafeDataToCsv {
    param(
        [Parameter(Mandatory = $false)]
        $Owners,

        [Parameter(Mandatory = $true)]
        [string]$SafeName,

        [Parameter(Mandatory = $true)]
        [string]$OutputCsvPath,

        [Parameter(Mandatory = $false)]
        [string]$NoMembersText = ""
    )

    $rows = @()
    $ownerList = @($Owners)

    if ($ownerList.Count -eq 0 -or $null -eq $ownerList[0]) {
        $emptyRow = New-SafeCsvRow -SafeValue $SafeName
        if (-not [string]::IsNullOrWhiteSpace($NoMembersText)) {
            $emptyRow.memberName = $NoMembersText
        }
        $rows += $emptyRow
    }
    else {
        for ($index = 0; $index -lt $ownerList.Count; $index++) {
            $safeValue = if ($index -eq 0) { $SafeName } else { '' }
            $rows += New-SafeCsvRow -Owner $ownerList[$index] -SafeValue $safeValue
        }
    }

    $rows | Export-Csv -Delimiter "," -Path $OutputCsvPath -Append -Force -NoTypeInformation
}



# Init filenames
$runTimestamp = Get-Date -Format 'yyyy-MM-dd_HH\hmm\m'
$outputFolder = Join-Path $ScriptLocation $runTimestamp

if (-not (Test-Path $outputFolder)) {
    New-Item -Path $outputFolder -ItemType Directory -Force | Out-Null
}

$output_SafesNotFound = Join-Path $outputFolder "Safes Not Found.csv"
$output_OrphanedSafes = Join-Path $outputFolder "Safes Orphaned.csv"
$output_RecoverableFullAccessSafes = Join-Path $outputFolder "Safes Full permissions.csv"
$output_RecoverableCombinedAccessSafes = Join-Path $outputFolder "Safes Combined permissions.csv"
$output_UnableToAccessSafes = Join-Path $outputFolder "Safes Unable To Access.csv"


Function Check-RequiredPermissionsFULL {
    param (
        [PSCustomObject]$permissions
    )
    
    $hasRequiredPermissions = $true
    foreach ($perm in $global:SafePermissionsMinimum) {
        if (-not $permissions.$perm) {
            $hasRequiredPermissions = $false
            break
        }
    }
    
    return $hasRequiredPermissions
}

Function Check-SegregatedManageable {
    param (
        [Parameter(Mandatory = $true)]
        $SafeMembers # Array of objects representing the members and their permissions
    )

    $safeManagerGroups = @()
    $endUserEntities = @() # Can be users or groups

    foreach ($member in $SafeMembers) {
        if ($member.memberType -eq "User" -and $member.isPredefinedUser -eq $false) {
            # Check if this user can be considered as an End User
            $isEndUser = $member.permissions.listAccounts -eq $true -and 
                         ($member.permissions.useAccounts -eq $true -or $member.permissions.retrieveAccounts -eq $true)

            if ($isEndUser) {
                $endUserEntities += $member
            }
        }
        elseif ($member.memberType -eq "Group") {
            # Check for Safe Manager permissions within groups
            $isSafeManager = $true
            foreach ($perm in $global:SafeManagerPermissions) {
                if (-not $member.permissions.$perm -eq $true) {
                    $isSafeManager = $false
                    break
                }
            }

            if ($isSafeManager) {
                $safeManagerGroups += $member
            }
            # Also check if group can be considered as an End User
            $isEndUser = $member.permissions.listAccounts -eq $true -and 
                         ($member.permissions.useAccounts -eq $true -or $member.permissions.retrieveAccounts -eq $true)

            if ($isEndUser) {
                $endUserEntities += $member
            }
        }
    }

    # Ensure segregation: at least one group must be a Safe Manager and at least one entity (user or group) must be an End User
    if ($safeManagerGroups -and $endUserEntities) {
        return @{
            SafeManagers = $safeManagerGroups
            EndUsers = $endUserEntities
        }
    }
    else {
        return $null
    }
}


Function FilterOutBuiltInSafes ($safes){
      Write-LogMessage -type Info -MSG "Filtering Builtin Safes" -Early
      # Dynamically identify base names of CPM safes and add to exclusion list
      $dynamicSafePatterns = @('_Workspace$', '_Info$', '_ADInternal$', '_Accounts$', '_Pending')
      $baseNames = @()
      
      foreach ($safe in $safes) {
          foreach ($pattern in $dynamicSafePatterns) {
              if ($safe -match $pattern) {
                  # Extract base name by removing the dynamic part
                  $baseName = $safe -replace $pattern, ''
                  $baseNames += $baseName
                  break
              }
          }
      }
      
      $baseNames = $baseNames | Select-Object -Unique
      
      # Combine lists
      $combinedExclusions = $excludeBuiltInSafes + $baseNames

      # Init count
      $originalCount = $safes.Count
   
      # Filter the $safes array
      $filteredSafes = $safes | Where-Object {
      $safe = $_
      $exclude = $false

      # Check for combined exclusions
      if ($combinedExclusions -contains $safe) {
          $exclude = $true
      }

      # Handle CPM patterns
      foreach ($pattern in $dynamicSafePatterns) {
          if ($safe -match $pattern) {
              $exclude = $true
              break
          }
      }

      # Exclude the safe if $exclude is true
      -not $exclude
      }
      $filteredOutCount = $originalCount - $filteredSafes.Count
      Write-LogMessage -type Info -MSG "Filtered out $($filteredOutCount) BuiltIn safes" -Early

      return $filteredSafes
}



# Main
Try{

    # Select mode if not ran from command line
    if (-not $ExecutionMode) {
        $ExecutionMode = Get-Choice -Title "Select Execution Mode" -Options @("BasicAudit", "ComprehensiveAudit")
        Write-LogMessage -type Info -MSG "Running in $($ExecutionMode) mode." -Early
        Start-Sleep 2
        Write-LogMessage -type Warning -MSG "You should run the script with -ExecutionMode BasicAudit or -ExecutionMode ComprehensiveAudit flag to skip this prompt each time."
        Start-Sleep 5
    }

    # Build PVWA Urls
    $platformURLs = DetermineTenantTypeURLs -PortalURL $PortalURL
    $IdentityAPIURL = $platformURLs.IdentityURL
    $pvwaAPI = $platformURLs.PVWA_API_URLs.PVWAAPI
    
    # Auditor related
    $URL_UsersGroups = $pvwaAPI + "/UserGroups"
    $URL_UserSetGroup = $URL_UsersGroups + "/{0}/Members"
    $URL_UserDelGroup = $URL_UsersGroups + "/{0}/Members/{1}"

    # Login
    Refresh-Token -PlatformURLs $platformURLs -creds $Credentials -ForceAuthType $ForceAuthType
	
	# Insert/Remove user from Auditors group
	##$AuditorsId = (Get-AuditorsGroup -URLAPI $pvwaAPI -logonheader $logonHeader).id
	##Insert-AuditorsGroup -UsernameToAdd $Credentials.UserName -URLAPI $pvwaAPI -AuditorsId $AuditorsId -logonheader $logonheader

    # Check if user has Safe Auditors permissions
    $Get_CurrentAuditorGroupAndMembers = Get-AuditorsGroup -URLAPI $pvwaAPI -logonheader $logonheader
    Write-LogMessage -type Info -MSG "Checking if user: $($Credentials.UserName) has Safe Auditor permissions.." -Early
    if ($Get_CurrentAuditorGroupAndMembers.members.username -contains $Credentials.UserName){
        Write-LogMessage -type Info -MSG "User has Auditor permission, proceeding." -Early
    }Else{
        Write-LogMessage -type Warning -MSG "User $($Credentials.UserName) doesn't have Auditor permissions, please be advised you may not see all available safes."
        $userDecision = Read-Host "You do not have Auditor permissions. Do you want to continue anyway? (Y/N)"
        if ($userDecision -ne 'Y') {
            Write-LogMessage -type Info -MSG "User chose not to proceed. Exiting script." -Early
            Pause
            Exit
        }
        else{
            Write-LogMessage -type Info -MSG "User chose to proceed." -Early
        }
    }

    if (-not($SafesFromFile)) {
        $validChoice = $false
    
        do {
            Write-Host "=====================================================" -ForegroundColor Cyan
            Write-LogMessage -type Warning -MSG "Since you didn't provide a file using the -SafesFromFile flag when you ran the script."
            Write-LogMessage -type Warning -MSG "Here are the other options you can choose from: "
            Write-Host "=====================================================" -ForegroundColor Cyan
    
            Write-Host "1. Provide a filename now." -ForegroundColor Magenta
            Write-Host "2. Type the safename manually (multiple safes can be typed using ',' comma char)." -ForegroundColor Magenta
            Write-Host "3. Select specific safes from all available Safes in the vault." -ForegroundColor Magenta
            Write-Host "4. Check all available Safes in the vault." -ForegroundColor Magenta
            Write-Host "Q. Press Q to quit." -ForegroundColor Red
            Write-Host "=====================================================" -ForegroundColor Cyan
    
            $choice = Read-Host "Please enter your choice (1-4) or Q to quit"
    
            switch ($choice) {
                "1" {
                    Write-Host "You chose to provide a filename: $filename" -ForegroundColor Green
                    $validChoice = $true
                    $Safes = gc $(Get-UserFile)
                }
                "2" {
                    $safenamesInput = Read-Host "Type the safename(s) manually, separated by commas"
                    $safes = $safenamesInput -split ',\s*'
                    Write-Host "You chose to manually type safename(s): $safenamesInput" -ForegroundColor Green
                    $validChoice = $true
                }
                "3" {
                    Write-Host "You chose to get all Safes and select specific ones." -ForegroundColor Green
                    $validChoice = $true
                    $Get_Safes = Get-Safes -URLAPI $pvwaAPI -logonHeader $logonheader
                    # Filter builtin before showing the option
                    $filteredSafes = FilterOutBuiltInSafes $($Get_Safes.safename)
                    Write-LogMessage -type Info -MSG "Safes count after filter $($filteredSafes.count)" -Early
                    $safes = $filteredSafes | Out-GridView -PassThru -Title "Select Safes"
                    if ($safes) {
                        Write-Host "You have selected the following safes:" -ForegroundColor Green
                        $safes | ForEach-Object { Write-Host $_ -ForegroundColor Cyan }
                    } else {
                        Write-Host "No safes were selected." -ForegroundColor Red
                    }
                }
    
                "4" {
                    Write-Host "You chose to get all Safes and work on them." -ForegroundColor Green
                    $validChoice = $true
                    $Get_Safes = Get-Safes -URLAPI $pvwaAPI -logonHeader $logonheader
                    $filteredSafes = FilterOutBuiltInSafes $($Get_Safes.safename)
                    Write-LogMessage -type Info -MSG "Safes count after filter $($filteredSafes.count)" -Early
                    $safes = $filteredSafes
                }
                "Q" {
                    Write-Host "Quitting..." -ForegroundColor Red
                    $validChoice = $true
                    Exit
                }
                default {
                    Write-Host "Invalid choice. Please select a valid option." -ForegroundColor Red
                }
            }
        } while (-not $validChoice)
        } else {
            if (Test-Path -Path $SafesFromFile) {
                $Safes = Get-Content $SafesFromFile
            } else {
                Write-Host "The file path '$SafesFromFile' does not exist or is not accessible." -ForegroundColor Red
                exit
            }
        }
    
    # filter out PPA (Personal Privileged Account) safes as these are personal safes and shouldn't be passed to another person.
    Write-LogMessage -type Info -MSG "Filtering out all the PPA (Personal Privileged Account) Safes" -Early
    $safes = $safes | where {$_ -notlike "PPA_I_*"}
    Write-LogMessage -type Info -MSG "Safes count after filter $($safes.count)" -Early
    Start-Sleep 2

    # Iterate through the list provided and get member details and permissions for each safe and store it in a variable.
    Write-LogMessage -type Info -MSG "Start checking safes." -Early
    [int]$counter = 1
    [int]$totalSafes = $safes.Count
    Foreach ($Safe in $safes){
        $ownersList = $null
        $safeOwnersFULL = $null
        $safeOwners = $null
        $segregatedManageable = $null

        Try
        {
            Write-Host "Working on safe: $safe"
            Refresh-Token -PlatformURLs $platformURLs -creds $Credentials -ForceAuthType $ForceAuthType
            # Get Owner list for each Safe
            $ownersList = Invoke-RestMethod -Uri ("$pvwaAPI/Safes/$($safe)/Members?filter=includePredefinedUsers eq true") -Method Get -Headers $logonHeader -ContentType "application/json" -ErrorVariable pvwaERR
        }
        Catch
        {
            Write-LogMessage -type Error -MSG $_.ErrorDetails.Message
            # In case of acess errors
            if($_.ErrorDetails.Message -like "*unauthorized to view owners*"){
                    Write-LogMessage -type Warning -MSG "Unable to process safe: $safe"
                    Write-Host ""
                    [PSCustomObject]@{
                    Safe = $Safe
                    ErrorDisplay = $_.ErrorDetails.Message
                    } | Export-Csv -Delimiter "," $output_UnableToAccessSafes -Append -Force -NoTypeInformation
                    $WarningAccess = $true
            }
            Elseif($_.ErrorDetails.Message -like "*was not found*"){
               Write-LogMessage -type Warning -MSG "Safe '$($safe)' not found!"
                [PSCustomObject]@{
                    SafeNotFound = $Safe
                    } | Export-Csv -Delimiter "," $output_SafesNotFound -Append -Force -NoTypeInformation
                Write-Host ""
            }   
            Else{
                Write-Host "Couldn't get Safe owners for safe '$($safe)', fix it and rerun the script"
                Write-Host ""
            }
        }
            # Check Owner permissions
            $safeOwners = $ownersList.value | where {$_.safeName -eq $safe -and ($_.memberName -notin $excludeBuiltInUsers)} | select safeName,memberName,memberType,permissions
            $safeOwnersFULL = $ownersList.value | where {$_.safeName -eq $Safe -and (Check-RequiredPermissionsFULL -permissions $_.permissions) -and ($_.memberName -notin $excludeBuiltInUsers)} | select safeName,memberName,memberType,permissions
            $segregatedManageable = $ownersList.value | where {$_.safeName -eq $Safe -and (Check-SegregatedManageable -SafeMembers $ownersList.value) -and ($_.memberName -notin $excludeBuiltInUsers)} | select safeName,memberName,memberType,permissions
            
            # If any owners have full permissions to manage safe.
            if($ExecutionMode -and $safeOwnersFULL){
                Write-Host "[$($counter)/$($totalSafes)] Safe '$($Safe)' is OK, it has the following member/s that can manage it:" -ForegroundColor Green
                $counter += 1
                $($safeOwnersFULL.memberName) | Write-host -ForegroundColor blue -BackgroundColor Gray
                Write-Host ""
                Export-SafeDataToCsv -Owners $safeOwnersFULL -SafeName $Safe -OutputCsvPath $output_RecoverableFullAccessSafes
            }
            # If ComprehensiveAudit flag
            ElseIf($ExecutionMode -eq "ComprehensiveAudit" -and ($segregatedManageable) -and ($ownersList)){
                write-host "[$($counter)/$($totalSafes)] Safe '$($Safe)' is OK, it has the following" -ForegroundColor Green -NoNewline ; Write-Host " Combination " -ForegroundColor Yellow -BackgroundColor Magenta -NoNewline;Write-Host  "of member/s that can manage it:" -ForegroundColor Green
                $counter += 1
                $($segregatedManageable.memberName) | Write-host -ForegroundColor blue -BackgroundColor Gray
                Write-Host ""
                Export-SafeDataToCsv -Owners $segregatedManageable -SafeName $Safe -OutputCsvPath $output_RecoverableCombinedAccessSafes
            }
             # Orphan scenario basicAudit
            elseif ($ExecutionMode -eq "BasicAudit" -and $safeOwnersFULL -eq $null -and $ownersList) {
                Write-Host "[$($counter)/$($totalSafes)] Safe '$($Safe)' is Orphaned" -ForegroundColor Red
                $counter += 1
                Write-Host ""
                if ($safeOwners -eq $null) {
                    Export-SafeDataToCsv -SafeName $Safe -OutputCsvPath $output_OrphanedSafes -NoMembersText "** NO SAFE OWNERS FOUND **"
                } else {
                    Export-SafeDataToCsv -Owners $safeOwners -SafeName $Safe -OutputCsvPath $output_OrphanedSafes
                }
            }
            # Orphan scenario ComprehensiveAudit
            elseif ($ExecutionMode -eq "ComprehensiveAudit" -and $safeOwnersFULL -eq $null -and $segregatedManageable -eq $null -and $ownersList) {
                Write-Host "[$($counter)/$($totalSafes)] Safe '$($Safe)' is Orphaned" -ForegroundColor Red
                $counter += 1
                Write-Host ""
                if ($safeOwners -eq $null) {
                    Export-SafeDataToCsv -SafeName $Safe -OutputCsvPath $output_OrphanedSafes -NoMembersText "** NO SAFE OWNERS FOUND **"
                } else {
                    Export-SafeDataToCsv -Owners $safeOwners -SafeName $Safe -OutputCsvPath $output_OrphanedSafes
                }
            }
    }
    # In case permission related errors, lets tell the user they should address those.
    Write-Host ""
    Write-Host "***"
    Write-LogMessage -type Success -MSG "****** Results saved under `"$outputFolder`" ******"
    Write-Host "***"
    if($WarningAccess){
        Write-LogMessage -type Warning -MSG "We noticed some safes were inaccessible, you should run the script with a user that has Audit permissions"
    }
}
Catch{
        # Output the terminating error
        Write-LogMessage -Type Error -Msg "Error: $(Collect-ExceptionMessage $_.exception.message $($_.ErrorDetails.Message) $($_.exception.status) $($_.exception.Response.ResponseUri.AbsoluteUri))"
}
Finally{
        # In case command errors in the middle of the loop, lets logoff and clean creds
        ##Try{Extract-AuditorsGroup -UsernameToRemove $Credentials.UserName -URLAPI $pvwaAPI -AuditorsId $AuditorsId -logonheader $logonheader}Catch{}
        # Logoff
        Try{Invoke-RestMethod -Uri $($platformURLs.PVWA_API_URLs.Logoff) -Method Post -Headers $logonHeader | Out-Null}Catch{}
}

# SIG # Begin signature block
# MIIzFwYJKoZIhvcNAQcCoIIzCDCCMwQCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCACj0B+AYBkQDW7
# 0bMERJO7dgCmsRBu/oCBU3Czz8GrD6CCGJkwggROMIIDNqADAgECAg0B7l8Wnf+X
# NStkZdZqMA0GCSqGSIb3DQEBCwUAMFcxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBH
# bG9iYWxTaWduIG52LXNhMRAwDgYDVQQLEwdSb290IENBMRswGQYDVQQDExJHbG9i
# YWxTaWduIFJvb3QgQ0EwHhcNMTgwOTE5MDAwMDAwWhcNMjgwMTI4MTIwMDAwWjBM
# MSAwHgYDVQQLExdHbG9iYWxTaWduIFJvb3QgQ0EgLSBSMzETMBEGA1UEChMKR2xv
# YmFsU2lnbjETMBEGA1UEAxMKR2xvYmFsU2lnbjCCASIwDQYJKoZIhvcNAQEBBQAD
# ggEPADCCAQoCggEBAMwldpB5BngiFvXAg7aEyiie/QV2EcWtiHL8RgJDx7KKnQRf
# JMsuS+FggkbhUqsMgUdwbN1k0ev1LKMPgj0MK66X17YUhhB5uzsTgHeMCOFJ0mpi
# Lx9e+pZo34knlTifBtc+ycsmWQ1z3rDI6SYOgxXG71uL0gRgykmmKPZpO/bLyCiR
# 5Z2KYVc3rHQU3HTgOu5yLy6c+9C7v/U9AOEGM+iCK65TpjoWc4zdQQ4gOsC0p6Hp
# sk+QLjJg6VfLuQSSaGjlOCZgdbKfd/+RFO+uIEn8rUAVSNECMWEZXriX7613t2Sa
# er9fwRPvm2L7DWzgVGkWqQPabumDk3F2xmmFghcCAwEAAaOCASIwggEeMA4GA1Ud
# DwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSP8Et/qC5FJK5N
# UPpjmove4t0bvDAfBgNVHSMEGDAWgBRge2YaRQ2XyolQL30EzTSo//z9SzA9Bggr
# BgEFBQcBAQQxMC8wLQYIKwYBBQUHMAGGIWh0dHA6Ly9vY3NwLmdsb2JhbHNpZ24u
# Y29tL3Jvb3RyMTAzBgNVHR8ELDAqMCigJqAkhiJodHRwOi8vY3JsLmdsb2JhbHNp
# Z24uY29tL3Jvb3QuY3JsMEcGA1UdIARAMD4wPAYEVR0gADA0MDIGCCsGAQUFBwIB
# FiZodHRwczovL3d3dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzANBgkqhkiG
# 9w0BAQsFAAOCAQEAI3Dpz+K+9VmulEJvxEMzqs0/OrlkF/JiBktI8UCIBheh/qvR
# XzzGM/Lzjt0fHT7MGmCZggusx/x+mocqpX0PplfurDtqhdbevUBj+K2myIiwEvz2
# Qd8PCZceOOpTn74F9D7q059QEna+CYvCC0h9Hi5R9o1T06sfQBuKju19+095VnBf
# DNOOG7OncA03K5eVq9rgEmscQM7Fx37twmJY7HftcyLCivWGQ4it6hNu/dj+Qi+5
# fV6tGO+UkMo9J6smlJl1x8vTe/fKTNOvUSGSW4R9K58VP3TLUeiegw4WbxvnRs4j
# vfnkoovSOWuqeRyRLOJhJC2OKkhwkMQexejgcDCCBaIwggSKoAMCAQICEHgDGEJF
# cIpBz28BuO60qVQwDQYJKoZIhvcNAQEMBQAwTDEgMB4GA1UECxMXR2xvYmFsU2ln
# biBSb290IENBIC0gUjMxEzARBgNVBAoTCkdsb2JhbFNpZ24xEzARBgNVBAMTCkds
# b2JhbFNpZ24wHhcNMjAwNzI4MDAwMDAwWhcNMjkwMzE4MDAwMDAwWjBTMQswCQYD
# VQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2lnbiBudi1zYTEpMCcGA1UEAxMgR2xv
# YmFsU2lnbiBDb2RlIFNpZ25pbmcgUm9vdCBSNDUwggIiMA0GCSqGSIb3DQEBAQUA
# A4ICDwAwggIKAoICAQC2LcUw3Xroq5A9A3KwOkuZFmGy5f+lZx03HOV+7JODqoT1
# o0ObmEWKuGNXXZsAiAQl6fhokkuC2EvJSgPzqH9qj4phJ72hRND99T8iwqNPkY2z
# BbIogpFd+1mIBQuXBsKY+CynMyTuUDpBzPCgsHsdTdKoWDiW6d/5G5G7ixAs0sdD
# HaIJdKGAr3vmMwoMWWuOvPSrWpd7f65V+4TwgP6ETNfiur3EdaFvvWEQdESymAfi
# dKv/aNxsJj7pH+XgBIetMNMMjQN8VbgWcFwkeCAl62dniKu6TjSYa3AR3jjK1L6h
# wJzh3x4CAdg74WdDhLbP/HS3L4Sjv7oJNz1nbLFFXBlhq0GD9awd63cNRkdzzr+9
# lZXtnSuIEP76WOinV+Gzz6ha6QclmxLEnoByPZPcjJTfO0TmJoD80sMD8IwM0kXW
# LuePmJ7mBO5Cbmd+QhZxYucE+WDGZKG2nIEhTivGbWiUhsaZdHNnMXqR8tSMeW58
# prt+Rm9NxYUSK8+aIkQIqIU3zgdhVwYXEiTAxDFzoZg1V0d+EDpF2S2kUZCYqaAH
# N8RlGqocaxZ396eX7D8ZMJlvMfvqQLLn0sT6ydDwUHZ0WfqNbRcyvvjpfgP054d1
# mtRKkSyFAxMCK0KA8olqNs/ITKDOnvjLja0Wp9Pe1ZsYp8aSOvGCY/EuDiRk3wID
# AQABo4IBdzCCAXMwDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMD
# MA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFB8Av0aACvx4ObeltEPZVlC7zpY7
# MB8GA1UdIwQYMBaAFI/wS3+oLkUkrk1Q+mOai97i3Ru8MHoGCCsGAQUFBwEBBG4w
# bDAtBggrBgEFBQcwAYYhaHR0cDovL29jc3AuZ2xvYmFsc2lnbi5jb20vcm9vdHIz
# MDsGCCsGAQUFBzAChi9odHRwOi8vc2VjdXJlLmdsb2JhbHNpZ24uY29tL2NhY2Vy
# dC9yb290LXIzLmNydDA2BgNVHR8ELzAtMCugKaAnhiVodHRwOi8vY3JsLmdsb2Jh
# bHNpZ24uY29tL3Jvb3QtcjMuY3JsMEcGA1UdIARAMD4wPAYEVR0gADA0MDIGCCsG
# AQUFBwIBFiZodHRwczovL3d3dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5LzAN
# BgkqhkiG9w0BAQwFAAOCAQEArPfMFYsweagdCyiIGQnXHH/+hr17WjNuDWcOe2LZ
# 4RhcsL0TXR0jrjlQdjeqRP1fASNZhlZMzK28ZBMUMKQgqOA/6Jxy3H7z2Awjuqgt
# qjz27J+HMQdl9TmnUYJ14fIvl/bR4WWWg2T+oR1R+7Ukm/XSd2m8hSxc+lh30a6n
# sQvi1ne7qbQ0SqlvPfTzDZVd5vl6RbAlFzEu2/cPaOaDH6n35dSdmIzTYUsvwyh+
# et6TDrR9oAptksS0Zj99p1jurPfswwgBqzj8ChypxZeyiMgJAhn2XJoa8U1sMNSz
# BqsAYEgNeKvPF62Sk2Igd3VsvcgytNxN69nfwZCWKb3BfzCCBugwggTQoAMCAQIC
# EHe9DgW3WQu2HUdhUx4/de0wDQYJKoZIhvcNAQELBQAwUzELMAkGA1UEBhMCQkUx
# GTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExKTAnBgNVBAMTIEdsb2JhbFNpZ24g
# Q29kZSBTaWduaW5nIFJvb3QgUjQ1MB4XDTIwMDcyODAwMDAwMFoXDTMwMDcyODAw
# MDAwMFowXDELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2Ex
# MjAwBgNVBAMTKUdsb2JhbFNpZ24gR0NDIFI0NSBFViBDb2RlU2lnbmluZyBDQSAy
# MDIwMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAyyDvlx65ATJDoFup
# iiP9IF6uOBKLyizU/0HYGlXUGVO3/aMX53o5XMD3zhGj+aXtAfq1upPvr5Pc+OKz
# GUyDsEpEUAR4hBBqpNaWkI6B+HyrL7WjVzPSWHuUDm0PpZEmKrODT3KxintkktDw
# tFVflgsR5Zq1LLIRzyUbfVErmB9Jo1/4E541uAMC2qQTL4VK78QvcA7B1MwzEuy9
# QJXTEcrmzbMFnMhT61LXeExRAZKC3hPzB450uoSAn9KkFQ7or+v3ifbfcfDRvqey
# QTMgdcyx1e0dBxnE6yZ38qttF5NJqbfmw5CcxrjszMl7ml7FxSSTY29+EIthz5hV
# oySiiDby+Z++ky6yBp8mwAwBVhLhsoqfDh7cmIsuz9riiTSmHyagqK54beyhiBU8
# wurut9itYaWvcDaieY7cDXPA8eQsq5TsWAY5NkjWO1roIs50Dq8s8RXa0bSV6KzV
# SW3lr92ba2MgXY5+O7JD2GI6lOXNtJizNxkkEnJzqwSwCdyF5tQiBO9AKh0ubcdp
# 0263AWwN4JenFuYmi4j3A0SGX2JnTLWnN6hV3AM2jG7PbTYm8Q6PsD1xwOEyp4Lk
# tjICMjB8tZPIIf08iOZpY/judcmLwqvvujr96V6/thHxvvA9yjI+bn3eD36blcQS
# h+cauE7uLMHfoWXoJIPJKsL9uVMCAwEAAaOCAa0wggGpMA4GA1UdDwEB/wQEAwIB
# hjATBgNVHSUEDDAKBggrBgEFBQcDAzASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1Ud
# DgQWBBQlndD8WQmGY8Xs87ETO1ccA5I2ETAfBgNVHSMEGDAWgBQfAL9GgAr8eDm3
# pbRD2VZQu86WOzCBkwYIKwYBBQUHAQEEgYYwgYMwOQYIKwYBBQUHMAGGLWh0dHA6
# Ly9vY3NwLmdsb2JhbHNpZ24uY29tL2NvZGVzaWduaW5ncm9vdHI0NTBGBggrBgEF
# BQcwAoY6aHR0cDovL3NlY3VyZS5nbG9iYWxzaWduLmNvbS9jYWNlcnQvY29kZXNp
# Z25pbmdyb290cjQ1LmNydDBBBgNVHR8EOjA4MDagNKAyhjBodHRwOi8vY3JsLmds
# b2JhbHNpZ24uY29tL2NvZGVzaWduaW5ncm9vdHI0NS5jcmwwVQYDVR0gBE4wTDBB
# BgkrBgEEAaAyAQIwNDAyBggrBgEFBQcCARYmaHR0cHM6Ly93d3cuZ2xvYmFsc2ln
# bi5jb20vcmVwb3NpdG9yeS8wBwYFZ4EMAQMwDQYJKoZIhvcNAQELBQADggIBACV1
# oAnJObq3oTmJLxifq9brHUvolHwNB2ibHJ3vcbYXamsCT7M/hkWHzGWbTONYBgIi
# ZtVhAsVjj9Si8bZeJQt3lunNcUAziCns7vOibbxNtT4GS8lzM8oIFC09TOiwunWm
# dC2kWDpsE0n4pRUKFJaFsWpoNCVCr5ZW9BD6JH3xK3LBFuFr6+apmMc+WvTQGJ39
# dJeGd0YqPSN9KHOKru8rG5q/bFOnFJ48h3HAXo7I+9MqkjPqV01eB17KwRisgS0a
# Ifpuz5dhe99xejrKY/fVMEQ3Mv67Q4XcuvymyjMZK3dt28sF8H5fdS6itr81qjZj
# yc5k2b38vCzzSVYAyBIrxie7N69X78TPHinE9OItziphz1ft9QpA4vUY1h7pkC/K
# 04dfk4pIGhEd5TeFny5mYppegU6VrFVXQ9xTiyV+PGEPigu69T+m1473BFZeIbuf
# 12pxgL+W3nID2NgiK/MnFk846FFADK6S7749ffeAxkw2V4SVp4QVSDAOUicIjY6i
# vSLHGcmmyg6oejbbarphXxEklaTijmjuGalJmV7QtDS91vlAxxCXMVI5NSkRhyTT
# xPupY8t3SNX6Yvwk4AR6TtDkbt7OnjhQJvQhcWXXCSXUyQcAerjH83foxdTiVdDT
# HvZ/UuJJjbkRcgyIRCYzZgFE3+QzDiHeYolIB9r1MIIHsTCCBZmgAwIBAgIMBmw4
# iuAOfBdrKw0JMA0GCSqGSIb3DQEBCwUAMFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQK
# ExBHbG9iYWxTaWduIG52LXNhMTIwMAYDVQQDEylHbG9iYWxTaWduIEdDQyBSNDUg
# RVYgQ29kZVNpZ25pbmcgQ0EgMjAyMDAeFw0yNTAxMjgxMDI4MzNaFw0yODAxMjkx
# MDI4MzNaMIH3MR0wGwYDVQQPDBRQcml2YXRlIE9yZ2FuaXphdGlvbjESMBAGA1UE
# BRMJNTEyMjkxNjQyMRMwEQYLKwYBBAGCNzwCAQMTAklMMQswCQYDVQQGEwJJTDEQ
# MA4GA1UECBMHQ2VudHJhbDEUMBIGA1UEBxMLUGV0YWggVGlrdmExEzARBgNVBAkT
# CjkgSGFwc2Fnb3QxHzAdBgNVBAoTFkN5YmVyQXJrIFNvZnR3YXJlIEx0ZC4xHzAd
# BgNVBAMTFkN5YmVyQXJrIFNvZnR3YXJlIEx0ZC4xITAfBgkqhkiG9w0BCQEWEmFk
# bWluQGN5YmVyYXJrLmNvbTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIB
# ANZQPlxrcfMjyi+hhEn41HogbUr17cJB+2rbTOBphAPzZEySpd+GObt2pAyYbXTb
# 1XGHRomYxq/fTVcDWn6ESHKqIpTUnTsai2FakMr4OINfey2c0Lw81SCwedG6ind+
# QxszJ3c1iAoyuO8fbNAJJQHKTNAdTCADAHrfHvv8fuF8iw8vZCP5E6JFdcvaNUL9
# 9lecTTlIuXMyfLoO/9Q6geZ30UeSibynHoZbGzzK20pxL9VM5LA9YiGtA+bfdRGe
# hlqhPD4KgBRkc9bogTxA78QaiBUEnYM1vMmKc86MjXSS6R+z5mFAdhcs5C6cqWdO
# wo5jVFXpwxQh0jNTalt/kkwTjlIeO3+fdDDYLmbmH3nIsMutaHyXPogVp7upktz9
# WeS9r0ZpqKw7viVe/CWS9Df8/ceZD9zBkIbTrYGFU02hDaWaN1pFs6V21iaiTaZX
# pnnpEbtgoy8rptlFFIf0GQBDD0mTBDm7lZ8rDfN7IECcahCN4dMfnFO/QFpxAILa
# ekomXUmtkH3WBaQl4hraHja+fCi4ZtKhYYTZWdakH6bvdkENywuze/liwv2OVdZ4
# qddJpbvblqa9jqnV8RhugofYVEBq6yyd6OgJosdFPIZN7upzrCmHJTiTDtBNQJ2z
# m7LXrryUF9yTyjeUjLbUfTKbpj4UzM3jcKu1J5jDL5zFAgMBAAGjggHVMIIB0TAO
# BgNVHQ8BAf8EBAMCB4AwgZ8GCCsGAQUFBwEBBIGSMIGPMEwGCCsGAQUFBzAChkBo
# dHRwOi8vc2VjdXJlLmdsb2JhbHNpZ24uY29tL2NhY2VydC9nc2djY3I0NWV2Y29k
# ZXNpZ25jYTIwMjAuY3J0MD8GCCsGAQUFBzABhjNodHRwOi8vb2NzcC5nbG9iYWxz
# aWduLmNvbS9nc2djY3I0NWV2Y29kZXNpZ25jYTIwMjAwVQYDVR0gBE4wTDBBBgkr
# BgEEAaAyAQIwNDAyBggrBgEFBQcCARYmaHR0cHM6Ly93d3cuZ2xvYmFsc2lnbi5j
# b20vcmVwb3NpdG9yeS8wBwYFZ4EMAQMwCQYDVR0TBAIwADBHBgNVHR8EQDA+MDyg
# OqA4hjZodHRwOi8vY3JsLmdsb2JhbHNpZ24uY29tL2dzZ2NjcjQ1ZXZjb2Rlc2ln
# bmNhMjAyMC5jcmwwHQYDVR0RBBYwFIESYWRtaW5AY3liZXJhcmsuY29tMBMGA1Ud
# JQQMMAoGCCsGAQUFBwMDMB8GA1UdIwQYMBaAFCWd0PxZCYZjxezzsRM7VxwDkjYR
# MB0GA1UdDgQWBBQewhxJyrlxdN3533DHK3x6hrz7uzANBgkqhkiG9w0BAQsFAAOC
# AgEAWgNDad105JaVijYhNrwnSPmm1mIhDpSvPDvIR4pENU9IdPcI8rxXRmJ083JM
# vIx5p7LvuBOTkyaNgZOjmkypMNM4NtMtHHdXAiWb6T+Udv4w0lcgUBWapeRxO7X5
# ok+E9lrVeSiiSrM/6TDF3xkAwcR5CzYjEYsgYa0H+hBXl9+oXe2QYFuArlQ0OfTv
# nXr2iFlvl0AKR7fRY0qBBGoKUATjGiYUFcigc9PyW2vml1BMxXx65jkKdoPIMZSJ
# Ka7xkExONB+t3uJc8yI+n2x24k1bjl8mJdnEkryUATe58vLxfYa93mLFC7VLCTND
# cJjFBvdL86F1HyveXhHX5XMlS/HPcnRk6VV8+zkr72fGP18cxl1nOAftgjOxh0mD
# Y6l9UMkOle1gSlf/S15z6VlRx+TkE/ZeL2n/tw4zHqWaNatHy+Zs2BIzaMdzP/u4
# tYTOuhQfXYnP5zrGw5ldYkIAQawVZwcODVO+FBb8/F3uTBbiMqCaOxy8RGLTqJlI
# bk+fBnkgtYyiIglUE10Y/FwI4qMgG2iZh97WsISLblu4Lfz9t7/bo54Y4bGqOdnW
# rz6e4hDhlkozop7MHG35nqHRN5Qx4iUDxvyDJLpZXG0kes+Cx+zkqhGvz9ST0bB6
# WH5RcnIk2Rog6Rr/bs0O1ZMS5DZy6vm1RB5fAZfAZ451uRwxghnUMIIZ0AIBATBs
# MFwxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMTIwMAYD
# VQQDEylHbG9iYWxTaWduIEdDQyBSNDUgRVYgQ29kZVNpZ25pbmcgQ0EgMjAyMAIM
# Bmw4iuAOfBdrKw0JMA0GCWCGSAFlAwQCAQUAoHwwEAYKKwYBBAGCNwIBDDECMAAw
# GQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisG
# AQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIN7v6eYiySQokUyIk0M3ZDoGkaLhjiV3
# +A+0+JJLHj+6MA0GCSqGSIb3DQEBAQUABIICABUbe0PpVMY6se+xR2iWwJdMOzRi
# BMyeTuFicN+1vPUHr5MRbNxLx+WIU9NCV+3sGG8153KKwkGLOZQFDwNEdlqz58bf
# Efmsz7kGoc5ZcQXrWvSGFCwAfLlGuuNp4CM7vQvYA4r4HTAlUJy/ceXV3rHg1SMX
# u729UYwyQFofMS6m0kJWp5h0O/PHIiUUQt9LFrp6nMdiuE1HYuUDnfy0EIaeu6fl
# gdndXg8gJn0axZagTtKfAhr7JQnL+KcughlRH2FFaysCd0pDs7dWtRQ1RTdhbZi5
# iVKbwIbhyIT3WKrnH5Zcdn52jzcZL2oBPz39T7cDRvS/REJSJlOdP/xaR/2HfZkN
# U5rR4/STOIdmiJjUfEsmF7aVrvp8l89M00AHx7qdlcN9P2F9UQxNWUR/bl8opBfZ
# ynPsbcmSRMNgz0QKwfO4AAKiB+UDUiMGz7zCqXM1faQU2JMxbAdvc5t9nckSuqxX
# RkKBdfhXVAq0G7wkNkxaoKlows3Os9X/pjvBB3Ia54jeKa13bc/g99yIm1YsEmW9
# B/cZMFDRL06kZdog10MUiE11pwSvYwb9Prya7/MJcKOZsoWqWpEARuygamGC57Rb
# 5RToNkOGd8C9ZnETVc1kkUZWQDP+J7YcAVfVe45xmA0yPdGtoFEBL/nrh15UW2ED
# +waennFQ1nqi5qd/oYIWuzCCFrcGCisGAQQBgjcDAwExghanMIIWowYJKoZIhvcN
# AQcCoIIWlDCCFpACAQMxDTALBglghkgBZQMEAgEwgd8GCyqGSIb3DQEJEAEEoIHP
# BIHMMIHJAgEBBgsrBgEEAaAyAgMBAjAxMA0GCWCGSAFlAwQCAQUABCCIXM89vgxD
# IPyoVVC6wWOumiWSgGvdPGOMZMtIW9VC9QIUcyPQJNblt1fON/unIbucl/AQN5QY
# DzIwMjYwMzI2MjI1NzQwWjADAgEBoFikVjBUMQswCQYDVQQGEwJCRTEZMBcGA1UE
# CgwQR2xvYmFsU2lnbiBudi1zYTEqMCgGA1UEAwwhR2xvYmFsc2lnbiBUU0EgZm9y
# IENvZGVTaWduMSAtIFI2oIISSzCCBmMwggRLoAMCAQICEAEACyAFs5QHYts+NnmU
# m6kwDQYJKoZIhvcNAQEMBQAwWzELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2Jh
# bFNpZ24gbnYtc2ExMTAvBgNVBAMTKEdsb2JhbFNpZ24gVGltZXN0YW1waW5nIENB
# IC0gU0hBMzg0IC0gRzQwHhcNMjUwNDExMTQ0NzM5WhcNMzQxMjEwMDAwMDAwWjBU
# MQswCQYDVQQGEwJCRTEZMBcGA1UECgwQR2xvYmFsU2lnbiBudi1zYTEqMCgGA1UE
# AwwhR2xvYmFsc2lnbiBUU0EgZm9yIENvZGVTaWduMSAtIFI2MIIBojANBgkqhkiG
# 9w0BAQEFAAOCAY8AMIIBigKCAYEAolvEqk1J5SN4PuCF6+aqCj7V8qyop0Rh94rL
# mY37Cn8er80SkfKzdJHJk3Tqa9QY4UwV6hedXfSb5gk0Xydy3MNEj1qE+ZomPEcj
# C7uRtGdfB/PtnieWJzjtPVUlmEPrUMsoFU7woJScRV1W6/6efi2BySHXshZ30V1E
# DZ2lKQ0DK3q3bI4sJE/5n/dQy8iL4hjTaS9v0YQy5RJY+o1NWhxP/HsNum67Or4r
# FDsGIE85hg5r4g3CXFuiqWvlNmPbCBWgdxp/PCqY0Lie04DuKbDwRd6nrm5AH5oI
# RJyFUjLvG4HO0L1UXYMuJ6J1JzO438RA0mJRvU2ZwbI6yiFHaS0x3SgFakvhELLn
# 4tmwngYPj+FDX3LaWHnni/MGJXRxnN0pQdYJqEYhKUlrMH9+2Klndcz/9yXYGEyw
# Tt88d3y+TUFvZlAA0BMOYMMrYFQEptlRg2DYrx5sWtX1qvCzk6sEBLRVPEbE0i+J
# 01ILlBzRpcJusZUQyGK2RVSOFfXPAgMBAAGjggGoMIIBpDAOBgNVHQ8BAf8EBAMC
# B4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwHQYDVR0OBBYEFIBDTPy6bR0T0nUS
# iAl3b9vGT5VUMFYGA1UdIARPME0wCAYGZ4EMAQQCMEEGCSsGAQQBoDIBHjA0MDIG
# CCsGAQUFBwIBFiZodHRwczovL3d3dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0b3J5
# LzAMBgNVHRMBAf8EAjAAMIGQBggrBgEFBQcBAQSBgzCBgDA5BggrBgEFBQcwAYYt
# aHR0cDovL29jc3AuZ2xvYmFsc2lnbi5jb20vY2EvZ3N0c2FjYXNoYTM4NGc0MEMG
# CCsGAQUFBzAChjdodHRwOi8vc2VjdXJlLmdsb2JhbHNpZ24uY29tL2NhY2VydC9n
# c3RzYWNhc2hhMzg0ZzQuY3J0MB8GA1UdIwQYMBaAFOoWxmnn48tXRTkzpPBAvtDD
# vWWWMEEGA1UdHwQ6MDgwNqA0oDKGMGh0dHA6Ly9jcmwuZ2xvYmFsc2lnbi5jb20v
# Y2EvZ3N0c2FjYXNoYTM4NGc0LmNybDANBgkqhkiG9w0BAQwFAAOCAgEAt6bHSpl2
# dP0gYie9iXw3Bz5XzwsvmiYisEjboyRZin+jqH26IFq7fQMIrN5VdX8KGl5pEe21
# b8skPfUctiroo6QS5oWESl4kzZow2iJ/qJn76TkvL+v2f4mHolGLBwyDm74fXr68
# W63xuiYSpnbf7NYPyBaHI7zJ/ErST4bA00TC+ftPttS+G/MhNUaKg34yaJ8Z6AEN
# nPdCB8VIrt/sqd6R1k89Ojx1jL36QBEPUr2dtIIlS3Ki74CU15YTvG+Xxt9cwE+0
# Gx/qRQv8YbF+UcsdgYU4jNRZB0kTV3Bsd3lyIWmt8DT4RQj9LQ1ILOpqG/Czwd9q
# 9GJL6jSJeSq1AC4ZocVMuqcYd/D9JpIML9BQ/wk5lgJkgXEc1gRgPsDsU9zz36Jy
# mN1+Yhvx0Vr67jr0Qfqk3V0z6/xVmEAJKafTeIfD9hQchjiGkyw3EKNiyHyM37rd
# K/BsTSx0rB3MHdqE9/dHQX5NUOQCWUvhkWy10u71yzGKWnbAWQ6NNuq9ftcwYFTm
# cyo5YbFwzfkyS+Y78+O9utqgi6VoE2NzVJbucqGLZtJFJzGJD7xe/rqULwYHeQ3H
# PSnNCagb6jqBeFSnXTx0GbuYuk3jA51dQNtsogVAGXCqHsh62QVAl/gadTfcRaMp
# IWAc3CPup3x19dDApspmRyOVzXBUtsiCWsIwggZZMIIEQaADAgECAg0B7BySQN79
# LkBdfEd0MA0GCSqGSIb3DQEBDAUAMEwxIDAeBgNVBAsTF0dsb2JhbFNpZ24gUm9v
# dCBDQSAtIFI2MRMwEQYDVQQKEwpHbG9iYWxTaWduMRMwEQYDVQQDEwpHbG9iYWxT
# aWduMB4XDTE4MDYyMDAwMDAwMFoXDTM0MTIxMDAwMDAwMFowWzELMAkGA1UEBhMC
# QkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExMTAvBgNVBAMTKEdsb2JhbFNp
# Z24gVGltZXN0YW1waW5nIENBIC0gU0hBMzg0IC0gRzQwggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQDwAuIwI/rgG+GadLOvdYNfqUdSx2E6Y3w5I3ltdPwx
# 5HQSGZb6zidiW64HiifuV6PENe2zNMeswwzrgGZt0ShKwSy7uXDycq6M95laXXau
# v0SofEEkjo+6xU//NkGrpy39eE5DiP6TGRfZ7jHPvIo7bmrEiPDul/bc8xigS5kc
# DoenJuGIyaDlmeKe9JxMP11b7Lbv0mXPRQtUPbFUUweLmW64VJmKqDGSO/J6ffwO
# WN+BauGwbB5lgirUIceU/kKWO/ELsX9/RpgOhz16ZevRVqkuvftYPbWF+lOZTVt0
# 7XJLog2CNxkM0KvqWsHvD9WZuT/0TzXxnA/TNxNS2SU07Zbv+GfqCL6PSXr/kLHU
# 9ykV1/kNXdaHQx50xHAotIB7vSqbu4ThDqxvDbm19m1W/oodCT4kDmcmx/yyDaCU
# sLKUzHvmZ/6mWLLU2EESwVX9bpHFu7FMCEue1EIGbxsY1TbqZK7O/fUF5uJm0A4F
# IayxEQYjGeT7BTRE6giunUlnEYuC5a1ahqdm/TMDAd6ZJflxbumcXQJMYDzPAo8B
# /XLukvGnEt5CEk3sqSbldwKsDlcMCdFhniaI/MiyTdtk8EWfusE/VKPYdgKVbGqN
# yiJc9gwE4yn6S7Ac0zd0hNkdZqs0c48efXxeltY9GbCX6oxQkW2vV4Z+EDcdaxoU
# 3wIDAQABo4IBKTCCASUwDgYDVR0PAQH/BAQDAgGGMBIGA1UdEwEB/wQIMAYBAf8C
# AQAwHQYDVR0OBBYEFOoWxmnn48tXRTkzpPBAvtDDvWWWMB8GA1UdIwQYMBaAFK5s
# BaOTE+Ki5+LXHNbH8H/IZ1OgMD4GCCsGAQUFBwEBBDIwMDAuBggrBgEFBQcwAYYi
# aHR0cDovL29jc3AyLmdsb2JhbHNpZ24uY29tL3Jvb3RyNjA2BgNVHR8ELzAtMCug
# KaAnhiVodHRwOi8vY3JsLmdsb2JhbHNpZ24uY29tL3Jvb3QtcjYuY3JsMEcGA1Ud
# IARAMD4wPAYEVR0gADA0MDIGCCsGAQUFBwIBFiZodHRwczovL3d3dy5nbG9iYWxz
# aWduLmNvbS9yZXBvc2l0b3J5LzANBgkqhkiG9w0BAQwFAAOCAgEAf+KI2VdnK0Jf
# gacJC7rEuygYVtZMv9sbB3DG+wsJrQA6YDMfOcYWaxlASSUIHuSb99akDY8elvKG
# ohfeQb9P4byrze7AI4zGhf5LFST5GETsH8KkrNCyz+zCVmUdvX/23oLIt59h07VG
# SJiXAmd6FpVK22LG0LMCzDRIRVXd7OlKn14U7XIQcXZw0g+W8+o3V5SRGK/cjZk4
# GVjCqaF+om4VJuq0+X8q5+dIZGkv0pqhcvb3JEt0Wn1yhjWzAlcfi5z8u6xM3vre
# U0yD/RKxtklVT3WdrG9KyC5qucqIwxIwTrIIc59eodaZzul9S5YszBZrGM3kWTeG
# CSziRdayzW6CdaXajR63Wy+ILj198fKRMAWcznt8oMWsr1EG8BHHHTDFUVZg6HyV
# PSLj1QokUyeXgPpIiScseeI85Zse46qEgok+wEr1If5iEO0dMPz2zOpIJ3yLdUJ/
# a8vzpWuVHwRYNAqJ7YJQ5NF7qMnmvkiqK1XZjbclIA4bUaDUY6qD6mxyYUrJ+kPE
# xlfFnbY8sIuwuRwx773vFNgUQGwgHcIt6AvGjW2MtnHtUiH+PvafnzkarqzSL3og
# sfSsqh3iLRSd+pZqHcY8yvPZHL9TTaRHWXyVxENB+SXiLBB+gfkNlKd98rUJ9dhg
# ckBQlSDUQ0S++qCV5yBZtnjGpGqqIpswggWDMIIDa6ADAgECAg5F5rsDgzPDhWVI
# 5v9FUTANBgkqhkiG9w0BAQwFADBMMSAwHgYDVQQLExdHbG9iYWxTaWduIFJvb3Qg
# Q0EgLSBSNjETMBEGA1UEChMKR2xvYmFsU2lnbjETMBEGA1UEAxMKR2xvYmFsU2ln
# bjAeFw0xNDEyMTAwMDAwMDBaFw0zNDEyMTAwMDAwMDBaMEwxIDAeBgNVBAsTF0ds
# b2JhbFNpZ24gUm9vdCBDQSAtIFI2MRMwEQYDVQQKEwpHbG9iYWxTaWduMRMwEQYD
# VQQDEwpHbG9iYWxTaWduMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA
# lQfoc8pm+ewUyns89w0I8bRFCyyCtEjG61s8roO4QZIzFKRvf+kqzMawiGvFtonR
# xrL/FM5RFCHsSt0bWsbWh+5NOhUG7WRmC5KAykTec5RO86eJf094YwjIElBtQmYv
# Tbl5KE1SGooagLcZgQ5+xIq8ZEwhHENo1z08isWyZtWQmrcxBsW+4m0yBqYe+bnr
# qqO4v76CY1DQ8BiJ3+QPefXqoh8q0nAue+e8k7ttU+JIfIwQBzj/ZrJ3YX7g6ow8
# qrSk9vOVShIHbf2MsonP0KBhd8hYdLDUIzr3XTrKotudCd5dRC2Q8YHNV5L6frxQ
# BGM032uTGL5rNrI55KwkNrfw77YcE1eTtt6y+OKFt3OiuDWqRfLgnTahb1SK8XJW
# bi6IxVFCRBWU7qPFOJabTk5aC0fzBjZJdzC8cTflpuwhCHX85mEWP3fV2ZGXhAps
# 1AJNdMAU7f05+4PyXhShBLAL6f7uj+FuC7IIs2FmCWqxBjplllnA8DX9ydoojRoR
# h3CBCqiadR2eOoYFAJ7bgNYl+dwFnidZTHY5W+r5paHYgw/R/98wEfmFzzNI9cpt
# ZBQselhP00sIScWVZBpjDnk99bOMylitnEJFeW4OhxlcVLFltr+Mm9wT6Q1vuC7c
# Z27JixG1hBSKABlwg3mRl5HUGie/Nx4yB9gUYzwoTK8CAwEAAaNjMGEwDgYDVR0P
# AQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFK5sBaOTE+Ki5+LX
# HNbH8H/IZ1OgMB8GA1UdIwQYMBaAFK5sBaOTE+Ki5+LXHNbH8H/IZ1OgMA0GCSqG
# SIb3DQEBDAUAA4ICAQCDJe3o0f2VUs2ewASgkWnmXNCE3tytok/oR3jWZZipW6g8
# h3wCitFutxZz5l/AVJjVdL7BzeIRka0jGD3d4XJElrSVXsB7jpl4FkMTVlezorM7
# tXfcQHKso+ubNT6xCCGh58RDN3kyvrXnnCxMvEMpmY4w06wh4OMd+tgHM3ZUACIq
# uU0gLnBo2uVT/INc053y/0QMRGby0uO9RgAabQK6JV2NoTFR3VRGHE3bmZbvGhwE
# XKYV73jgef5d2z6qTFX9mhWpb+Gm+99wMOnD7kJG7cKTBYn6fWN7P9BxgXwA6Jiu
# Dng0wyX7rwqfIGvdOxOPEoziQRpIenOgd2nHtlx/gsge/lgbKCuobK1ebcAF0nu3
# 64D+JTf+AptorEJdw+71zNzwUHXSNmmc5nsE324GabbeCglIWYfrexRgemSqaUPv
# kcdM7BjdbO9TLYyZ4V7ycj7PVMi9Z+ykD0xF/9O5MCMHTI8Qv4aW2ZlatJlXHKTM
# uxWJU7osBQ/kxJ4ZsRg01Uyduu33H68klQR4qAO77oHl2l98i0qhkHQlp7M+S8gs
# Vr3HyO844lyS8Hn3nIS6dC1hASB+ftHyTwdZX4stQ1LrRgyU4fVmR3l31VRbH60k
# N8tFWk6gREjI2LCZxRWECfbWSUnAZbjmGnFuoKjxguhFPmzWAtcKZ4MFWsmkEDGC
# A0kwggNFAgEBMG8wWzELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24g
# bnYtc2ExMTAvBgNVBAMTKEdsb2JhbFNpZ24gVGltZXN0YW1waW5nIENBIC0gU0hB
# Mzg0IC0gRzQCEAEACyAFs5QHYts+NnmUm6kwCwYJYIZIAWUDBAIBoIIBLTAaBgkq
# hkiG9w0BCQMxDQYLKoZIhvcNAQkQAQQwKwYJKoZIhvcNAQk0MR4wHDALBglghkgB
# ZQMEAgGhDQYJKoZIhvcNAQELBQAwLwYJKoZIhvcNAQkEMSIEIPZTFSmmGt14MHRh
# 3ZB6lxb8/BS/dnZKGMAjUs7qXLjVMIGwBgsqhkiG9w0BCRACLzGBoDCBnTCBmjCB
# lwQgcl7yf0jhbmm5Y9hCaIxbygeojGkXBkLI/1ord69gXP0wczBfpF0wWzELMAkG
# A1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2ExMTAvBgNVBAMTKEds
# b2JhbFNpZ24gVGltZXN0YW1waW5nIENBIC0gU0hBMzg0IC0gRzQCEAEACyAFs5QH
# Yts+NnmUm6kwDQYJKoZIhvcNAQELBQAEggGACGfgsOyv1mDN68Uy0mkYGkRU1TgK
# 27G2gd40SToQ70PYG5OWctxa7C4WleXF8OLks8hQX4lzdugZlT3EZ8PrW19dRzml
# dGPgPEXuYWc9p2YUN+25of8jHCM9qkZ4xqzluIz6D14qXuQugvRdstUCDaazBF3n
# S4/2g7ShA1h1UQ15sT1WuVfwAv9aZaXIFFu5XEsSEjDT6kub9eneoWKyf2EnCaOl
# hWBr/GJ5iUuYJpUt6xjXhDaVLYZikaEUsg4dY/xw0tUAFDItjyTgD85K92JnppHE
# fQLQqTbxaFGoRBBIp/y4UfaUaCN4aJia8WrDgy3GZgeW/aAWHHgplunxuChzf/+f
# nvgs9NIUhbqYKOo1pfWcTZQnc46TOJlBta8camRevXmzirCbT6Vnie4RPvuCmd9G
# VpFDA7/6n0zfxli2bq7KNd/enPrBq29qqWWv3ZJgpfiaSQ5i4851BCY/tLrsScir
# hCfaZXg63ZhmlEG8Gy48/w3bdOCpUzMBDKt9
# SIG # End signature block
