/*
Written by Perseus06

Name:
proccess_manager.c

Description:
The program gives the user information about all the running processes, including processes running by the system.
The program allows 3 main functionalities:
1. Watch all running processes on the system at the moment.
2. Print a analysis of a specific process (by PID).
3. Kill a process (by PID).
*/

#include <stdio.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <strings.h>

// global variables
#define FromBytesToMBDivision 1048576


// function for printing the username of the user who created a process. the function receives a handle to the process as a parameter.
void PrintProcessCreatorUsername(HANDLE ProcessHandle)
{
    // get the access token of the process with the right access, so we will be able to read the username of the creator from the process access token
    HANDLE ProcessAccessToken;
    OpenProcessToken(ProcessHandle, TOKEN_QUERY, &ProcessAccessToken);
    // if the function failed, print username is unknown with the error code and stop the function from running
    if(ProcessAccessToken==INVALID_HANDLE_VALUE)
    {
        printf("User created the process: UNKNOWN (error code: %d)\n", GetLastError());
        return;
    }

    // from the process access token, extract the token of the user who created the process, and save it in a TOKEN_USER struct (PTOKEN_USER is a pointer to TOKEN_USER struct).
    PTOKEN_USER ProcessCreatorToken = NULL;
    DWORD TokenUserLength = 64;
    ProcessCreatorToken = malloc(TokenUserLength);
    WINBOOL IsCorrect;
    IsCorrect = GetTokenInformation(ProcessAccessToken, TokenUser, (LPVOID)ProcessCreatorToken, TokenUserLength, &TokenUserLength);
    // if the extraction of the user token was not successful
    if(IsCorrect==0)
    {
        printf("User created the process: UNKNOWN (error code: %d)\n", GetLastError());
        return;
    }
    CloseHandle(ProcessAccessToken);

    // extract a pointer to the SID of the user from the user access token, and check validation of the SID
    PSID CreatorSIDPointer = ProcessCreatorToken->User.Sid;
    if(IsValidSid(CreatorSIDPointer)==0)
    {
        printf("User created the process: UNKNOWN (invalid SID)\n");
        return;
    }

    // creating null terminated buffers to contain the username of the user. In addition, creates a SID_NAME_USE struct that receives data from the function - the data is irelevant to us. 
    DWORD MaxUserNameLength = 256;
    DWORD MaxDomainNameLength = 64;
    char UserName[MaxUserNameLength];
    UserName[MaxUserNameLength]='\0';
    char DomainName[MaxUserNameLength];
    DomainName[MaxUserNameLength]='\0';
    SID_NAME_USE TypeOfUser;
    
    // translate the SID of the user to a full user name (domain name + user name)
    IsCorrect = LookupAccountSidA(NULL, CreatorSIDPointer, UserName, &MaxUserNameLength, DomainName, &MaxDomainNameLength, &TypeOfUser);
    if(IsCorrect==0)
    {
        printf("User created the process: UNKNOWN (error code: %d)\n", GetLastError());
        return;
    }
    
    /*from the pointer to the SID, trying to create a string that represents the SID itself.
      that is a bonus only for letting the program to print the SID with the username. if the SID string cannot be created, the program will print the username only and pass over the SID*/
    char* CreatorSIDString;
    IsCorrect  = ConvertSidToStringSidA(CreatorSIDPointer, &CreatorSIDString);
    // successfully created a string that represents the SID
    if (IsCorrect!=0)
    {
        printf("User created the process: %s (SID: %s)\n", UserName, CreatorSIDString);
    }
    // else, no SID will be printed today
    else
    {
        printf("User created the process: %s\n", UserName);
    }        
}


// function for printing the DLLs a single process has loaded to its' memory. receives a handle to the process as a parameter.
void PrintLoadedDLLsByProcess(HANDLE ProcessHandle, char ExecutablePath[256])
{
    // create an array to contain the hmodule (handle to module) of each DLL loaded by the process
    HMODULE DLLHandles[2048];
    DWORD BytesOfDLLHandlesReceived=0;
    
    // fill DLLHandles with the handles to the loaded modules
    EnumProcessModulesEx(ProcessHandle, DLLHandles, sizeof(DLLHandles), &BytesOfDLLHandlesReceived, LIST_MODULES_ALL);
    // if no bytes were filled to DLLHandles, it means the process has no loaded DLLs.
    if(BytesOfDLLHandlesReceived==0)
    {
        printf("DLLs: didn't detect any DLLs loaded by the process.\n");
        return;
    }

    // in case there are loaded DLLs by the process
    else
    {
        /* calculate the amount of loaded DLLs, which is the amount of HMODULEs (one HMODULE for each DLL).
           the calculation is the amount of total bytes received, divided by the amount of bytes in one HMODULE - this gives the amount of HMODULEs*/
        DWORD AmountOfDLLs = BytesOfDLLHandlesReceived / sizeof(HMODULE);
        printf("DLLS loaded by the process:\n");
        
        // create variables for the iteration to come afterwards
        int i, IsDLLNameFound;
        int FaildAttempts=0;
        char DLLName[256];
        int IsSelfExecutableIncludedAsDLL = 0;

        // iterating over the HMODULEs in the array.
        for(i=0;i<AmountOfDLLs;i++)
        {
            // find the name of the DLL by its' HMODULE
            IsDLLNameFound = GetModuleFileNameExA(ProcessHandle, DLLHandles[i], (LPSTR)DLLName, sizeof(DLLName)/sizeof(TCHAR));
            
            //if the name of the DLL was found, print it with the number of the DLL. 
            if(IsDLLNameFound!=0)
            {
                // if the DLL name we got is the name of the executable, ignore it 
                if (strcmp(DLLName, ExecutablePath)==0)
                {
                    IsSelfExecutableIncludedAsDLL =1;
                    continue;
                }

                /*printing the DLL number with the DLL name.
                must substract dll number with the failed attemps, because the printed numbers are organized only for the successful attemps (they are the only ones who matter).
                furetheremore, if the executable of the process is accidentally considered as DLL, we need to substract it also (with IsSelfExecutableIncludedAsDLL)*/
                printf("\t%d. %s\n", i+1-FaildAttempts-IsSelfExecutableIncludedAsDLL, DLLName);
            }

            // if the name could not be found (blocked due to security manners of the OS), update the amount of failed attempts.
            else
            {
                FaildAttempts++;
            }
        }

        // print the amount of DLLs which their name could not be found.
        if(FaildAttempts>0)
        {
            printf("could not get the names of %d DLLs.\n", FaildAttempts);
        }
    }
    return;
}


// function for printing the id of each thread of the process. the function receives the PID of the process and the amount of threads in the process as arguments.
void PrintThreadsId(DWORD ScannedProcessPid, DWORD AmountOfThreadsInProcess)
{
    // create a struct that receives the information about each thread we iterate over, including the thread's is.
    THREADENTRY32 CurrentThread;
    CurrentThread.dwSize = sizeof(THREADENTRY32);

    // create a interger that represents the amount of threads we found to this moment.
    int CurrentThreadInProcessIndex = 0;

    // take a snapshot of the threads list in the system - this list contains ALL threads in the system.
    HANDLE ThreadsSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);

    // check if the handle to the snapshot is invalid. if invalid it is, stop the running ogf the function.
    if (ThreadsSnapshot==INVALID_HANDLE_VALUE)
    {
        printf("could not get access to the threads of the process.\n");
        return;
    }

    // save the information of the first thread in the process, in the struct we created
    Thread32First(ThreadsSnapshot, &CurrentThread);
    
    // check if the first thread in the snpshot of the system is a thread of the scanned process. must do it seperatly from the loop, because the loop begins with skipping to the next thread.
    if (CurrentThread.th32OwnerProcessID==ScannedProcessPid)
    {
        CurrentThreadInProcessIndex++;
        printf("\tThread number %d id: %d\n", CurrentThreadInProcessIndex, CurrentThread.th32ThreadID);
    }

    // iterate over all threads of the process, one by one (like a node list of threads starting from the first thread we found already)
    while (Thread32Next(ThreadsSnapshot, &CurrentThread)==1)
    {
        // print the id of the thread only if the thread is a thread of the scanned process
        if (CurrentThread.th32OwnerProcessID==ScannedProcessPid)
        {
            CurrentThreadInProcessIndex++;
            printf("\tThread number %d id: %d\n", CurrentThreadInProcessIndex, CurrentThread.th32ThreadID);
        }
    }
    
    // check if there are threads we did not found, by comparing the total amount of threads in the process to the amount of relevant threads we found in the list.
    if (CurrentThreadInProcessIndex<AmountOfThreadsInProcess)
    {
        printf("could not get the id of %d threads.\n", (AmountOfThreadsInProcess-CurrentThreadInProcessIndex));
    }

    // print empty line for seperating the threads from rest f the values, and close the threads snapshot handle
    printf("%c", '\n');
    CloseHandle(ThreadsSnapshot);
    return;
}


// function for enumerating all the running processes in the system, by running over the active process links 
int AccessToActiveProcessLinks()
{
    // get a handle to the first process of the system
    HANDLE FirstProcess = CreateToolhelp32Snapshot(TH32CS_SNAPALL, 0);
    if(FirstProcess==0)
    {
        printf("\nERROR - could not gain access to the Active process links (EPROCESS list).\nThe handle to the first process in the EPROCESS list in invalid.\n\n");
        return -1;
    }

    // create a struct that holds the information about a process - used for the iteration afterwards
    PROCESSENTRY32 ProcessInformation;
    ProcessInformation.dwSize = sizeof(PROCESSENTRY32);

    // variables that hold the information about the memory of a process - used for the iteration afterwards
    SIZE_T WorkingSetSize;
    PROCESS_MEMORY_COUNTERS ProcessMemoryInfo;

    /* iterating over all the processes in the active process links, from the first one (the entry point) to the last.
       in each iteration the program saves the info in ProcessInformaion, prints the relevant info and move to the next process with Process32Next()
       the iteration ends when Process32Next() returns 0, which means there are no more processes in the active process list, so we scanned them all.
       The basic info of the process is received by Process32Next() in the loop condition, and the memory info is received in the loop itself (it's more advanced act)*/
    int NumberOfProcess = 1;
    Process32First(FirstProcess, &ProcessInformation);    
    printf("%d. System idle (pseudo process of the system)\nPID: %i\nWorking set: UNKNOWN (process secured by the OS)\n\n",NumberOfProcess, ProcessInformation.th32ProcessID);
    while(Process32Next(FirstProcess, &ProcessInformation))
    {
        NumberOfProcess++;
        WorkingSetSize=-1;
        
        // try to get a handle for the process in order to read its' memory stats. the three variables are defining the kind of access we need - access to read all information.
        HANDLE ProcessHandle;
        ProcessHandle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 1, ProcessInformation.th32ProcessID);
        
        // in case the handle is invalid, it means this is a SYSTEM process and we will not be able to read it's data.
        if (ProcessHandle==NULL)
        {
            // print only the basic data we got from ProcessInformation struct.
            printf("%d. %s\nPID: %i\nWorking set: UNKNOWN (process secured by the OS)\n\n", NumberOfProcess, ProcessInformation.szExeFile, ProcessInformation.th32ProcessID);
            continue;            
        }

        // save information about the memory of the process, and handle a case the information could not be get by the OS.
        GetProcessMemoryInfo(ProcessHandle, &ProcessMemoryInfo, sizeof(ProcessMemoryInfo));
        if (ProcessMemoryInfo.WorkingSetSize!=(SIZE_T)0)
        {
            // print the basic data from ProcessInformation, and the memory stats from ProcessMemoryInfo.
            printf("%d. %s\nPID: %i\nWorking set: %lu MB\n\n", NumberOfProcess, ProcessInformation.szExeFile, ProcessInformation.th32ProcessID, ProcessMemoryInfo.WorkingSetSize/FromBytesToMBDivision);
        }
        // close handle of the current handle in the iteration
        CloseHandle(ProcessHandle);
    }
    
    // after iterating the processes, close handle to the first process in the active process links (the handle that allowed all the enumeration from the beginning)
    CloseHandle(FirstProcess);

    // get general information about the performance of the OS, and printing the neccessary data. (use %lu to print SIZE_T data type)
    PERFORMANCE_INFORMATION GeneralPerformanceInfo;
    GetPerformanceInfo(&GeneralPerformanceInfo, sizeof(GeneralPerformanceInfo));
    SIZE_T TotalWorkingSetSize;
    TotalWorkingSetSize = GeneralPerformanceInfo.CommitTotal*GeneralPerformanceInfo.PageSize;
    SIZE_T TotalPhysicalMemorySize;
    TotalPhysicalMemorySize= GeneralPerformanceInfo.PhysicalTotal*GeneralPerformanceInfo.PageSize;
    printf("General performance information:\nTotal working Set: %lu MB\n"\
        "Physical memory in use: %lu MB\nSize of cache in memory: %lu MB (%lu bytes)\n"\
        "Amount of handles: %d\nAmount of processes: %d\n\n", TotalWorkingSetSize/FromBytesToMBDivision, TotalPhysicalMemorySize/FromBytesToMBDivision, GeneralPerformanceInfo.SystemCache/FromBytesToMBDivision, GeneralPerformanceInfo.SystemCache, GeneralPerformanceInfo.HandleCount, GeneralPerformanceInfo.ProcessCount);    
    return 0;
}


// function for scanning a single process by its PID.
int ScanProcess(DWORD Pid)
{
    //============ GET BASIC INFORMATION ABOUT THE PROCESS =============

    // get a handle to the first process of the system (for now, it's the current process, but it will change after starting iterating)
    HANDLE CurrentProcessSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPALL, 0);
    if(CurrentProcessSnapshot==INVALID_HANDLE_VALUE)
    {
        printf("\nERROR - could not gain access to the Active process links (EPROCESS list).\nThe handle to the first process in the EPROCESS list in invalid, and therefore there.\n\n");
        return -1;
    }

    // create a struct that holds the information about the process
    PROCESSENTRY32 ProcessInformation;
    ProcessInformation.dwSize = sizeof(PROCESSENTRY32);

    // iterating over all the processes in the active process links, until the specified process is found.
    int AreThereMoreProcesses;
    Process32First(CurrentProcessSnapshot, &ProcessInformation);
    while(Pid!=ProcessInformation.th32ProcessID)
    {
        // if we enterd the loop, it means the process' pid is not the one we need. so, we will move to the next process in the active process links.
        AreThereMoreProcesses = Process32Next(CurrentProcessSnapshot, &ProcessInformation);
        
        // checking if Process32Next() could get to the next process. if not, it means we scanned all the processes and found nothing, which means the PID don't exist.
        if(AreThereMoreProcesses==0)
        {
            printf("PID does not exist in the system.\n\n");
            return -1;
        }
    }

    // if the process was indeed found, print its' data from the PROCESSENTRY32 struct (ProcessInformation)
    printf("\nProcess name: %s\nPID: %d\nPPID: %d\nPriority class (larger number indicates higher priority): %d\nAmount of threads: %d\n", ProcessInformation.szExeFile, ProcessInformation.th32ProcessID, ProcessInformation.th32ParentProcessID, ProcessInformation.pcPriClassBase, ProcessInformation.cntThreads);
    PrintThreadsId(Pid, ProcessInformation.cntThreads);



    //============ GET ADVANCED INFORMATION ABOUT THE PROCESS ===========

    /* use this variable to understand if a function was successful or not (nonzero if successful, zero if faild).
    with this, we can make sure to print returned values of successful function runs only.*/
    DWORD IsSucceeded;

    // try to get a handle for the process in order to read advanced information about it. the three variables are defining the kind of access we need - access to read all information.
    HANDLE ProcessHandle;
    ProcessHandle = OpenProcess(READ_CONTROL | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 1, Pid);
    // in case the handle is invalid, it means this is a SYSTEM process and we will not be able to read it's data.
    if (ProcessHandle==NULL)
    {
        printf("Could not get more details, because this process is a hardly secured by the OS.\n\n");
        return -1;
    }

    // get information about the memory of the process, and save it in PROCESS_MEMORY_COUNTERS struct. also, handling a case the information could not be received by the OS.
    PROCESS_MEMORY_COUNTERS ProcessMemoryInfo;
    IsSucceeded = GetProcessMemoryInfo(ProcessHandle, &ProcessMemoryInfo, sizeof(ProcessMemoryInfo));
    if (IsSucceeded!=0)
    {
        printf("Working set: %lu MB (%lu bytes)\n", ProcessMemoryInfo.WorkingSetSize/1048576, ProcessMemoryInfo.WorkingSetSize);
    }

    // obtain the image (path to executable file of process), and handle a case the name could not be found
    char Image[256];
    IsSucceeded = GetModuleFileNameEx(ProcessHandle, NULL, Image, sizeof(Image));
    if(IsSucceeded!=0)
    {
        printf("Path to executable file of process: %s\n", Image);
    }

    // call self made functions for printing more advanced and complicated information about the process
    PrintProcessCreatorUsername(ProcessHandle);
    PrintLoadedDLLsByProcess(ProcessHandle, Image);

    // close the handle to the process before finishing the function run.
    printf("%c", '\n');
    CloseHandle(ProcessHandle);
    return 0;
}


// function for terminating a process (by PID)
int TerminateProcessByPID(DWORD Pid)
{
     // try to get a handle for the process in order to terminate it.
    HANDLE ProcessHandle;
    ProcessHandle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_INFORMATION, 1, Pid);
    if (ProcessHandle==NULL)
    {
        if (GetLastError()==87)
        {
            printf("PID does not exist in the system.\n\n");
        }
        else
        {
            printf("ERROR - could not get access to the process (could not retreive a handle from the OS)\nerror code: %d\n\n", GetLastError());
        }
        return -1;
    }

    // retreive the terminate status of the process. used for knowing how to terminate the process correctly (a clean kill).
    DWORD TerminateStatus;
    int DidGotExitCode;
    DidGotExitCode = GetExitCodeProcess(ProcessHandle, &TerminateStatus);
    // in case GetExitCodeProcess() failed, just use 0 as a terminate status (aggressively enforcing termination)
    if(DidGotExitCode==0)
    {
        TerminateStatus = 0;
    }

    // try to terminate the process, and print a parallel response to the termination.
    int DidTerminationSuceeded;
    DidTerminationSuceeded = TerminateProcess(ProcessHandle, TerminateStatus);
    CloseHandle(ProcessHandle);
    if (DidTerminationSuceeded!=0)
    {
        printf("successfully terminated the process.\n\n");
        return 0;
    }
    else
    {
        printf("ERROR - could not terminate the process.\nsystem error code: %d\n\n", GetLastError());
        return -1;
    }
}


// function for trying to get the SeDebugPrivilege for the program.
// used to grant access to protected processes (including processes created by SYSTEM), and pass the DACL of windows.
int GetSeDebugPrivilege()
{
    // getting handle over the program process
    HANDLE CurrentProcessHandle;
    DWORD CurrentProcessID;
    CurrentProcessID = GetCurrentProcessId();
    CurrentProcessHandle = OpenProcess(PROCESS_ALL_ACCESS, 0, CurrentProcessID);
    if(CurrentProcessHandle==INVALID_HANDLE_VALUE)
    {
        return 0;
    }

    // getting token of the program process, using the process handle
    HANDLE CurrentProcessToken;
    int check;
    check = OpenProcessToken(CurrentProcessHandle, TOKEN_ADJUST_PRIVILEGES, &CurrentProcessToken);
    // if could not receive the token of the process, the function terminates itself.
    // failure in getting the SeDebug privilege occurs when the program is not running as admin.
    if (check==0)
    {
        CloseHandle(CurrentProcessHandle);
        CloseHandle(CurrentProcessToken);
        return 0;
    }

    // if succeeded to get the token, create a struct that represents the SeDebug Privilege.
    LUID_AND_ATTRIBUTES SeDebugPrivilege;
    SeDebugPrivilege.Attributes = SE_PRIVILEGE_ENABLED;
    LookupPrivilegeValueA(NULL,SE_DEBUG_NAME, &SeDebugPrivilege.Luid);

    // granting SeDebug Privilege to the program, via editing the token of the process and using the LUID_AND_ATTRIBUTES struct we created.
    // the program asks from the system to get the privilege found in the SeDebugPrivilege struct (struct type LUID_AND_ATTRIBUTES).
    TOKEN_PRIVILEGES NewPrivileges;
    NewPrivileges.Privileges[0] = SeDebugPrivilege;
    NewPrivileges.PrivilegeCount=1;
    check = AdjustTokenPrivileges(CurrentProcessToken, 0, &NewPrivileges, sizeof(NewPrivileges), 0, 0);
    // failed to get the privilege.
    if(check==0)
    {
        CloseHandle(CurrentProcessHandle);
        CloseHandle(CurrentProcessToken);
        return 0;
    }
    // successfully got the privilege!
    // closing handles
    CloseHandle(CurrentProcessHandle);
    CloseHandle(CurrentProcessToken);
    return 1;
    
}


int main()
{
    /* check if the program succeeded to get SeDebug privilege. if not, a relevant message is printed to the user.
        It's important to mention the SeDebug privilege is only a bonus, to allow access to processes that are running by other users or SYSTEM.
        The program will work with or without this privilege, but will be able to analyze secured processes with it (which is of course better for us).*/
    int IsSeDebugPrivilegeSet;
    IsSeDebugPrivilegeSet = GetSeDebugPrivilege();
    if (IsSeDebugPrivilegeSet==0)
    {
        printf("\nWARNING: the software has limited access to processes runned by other users or SYSTEM, due to windows DACL security concept.\n\n");        
        Sleep(4000);
    }

    // create a string for the description of the program, to be printed in the beginning
    char *ProgramDescription;
    ProgramDescription = malloc(300);
    ProgramDescription = "\nWelcome to process manager!\n\nPlease enter one of the next options:\n1 - Watch all currently running processes\n2 - watch the information of specific process\n3 - kill a specific process\n4 - print the description of the program\n5 - exit\npay attention to enter a valid number only - if not, the program shall collapse!\n\n";
    
    // receive the act to do for the user
    printf("%senter number: ", ProgramDescription);
    int Choice;
    scanf_s("%d", &Choice, sizeof(int));

    // make the program run continuously, until the user asks to stop it (by entering 5)
    while(Choice!=5)
    {
        // enumerating processes
        if(Choice==1)
        {
            AccessToActiveProcessLinks();
        }

        // scan single process for information
        else if(Choice==2)
        {
            DWORD PID;
            printf("enter the PID of the process: ");
            scanf_s("%d", &PID, sizeof(DWORD));
            ScanProcess(PID);
        }

        // terminate single process
        else if(Choice==3)
        {
            DWORD PID;
            printf("enter the PID of the process: ");
            scanf_s("%d", &PID, sizeof(DWORD));
            TerminateProcessByPID(PID);
        }

        // print again the description of the program
        else if(Choice==4)
        {
            printf("%s", ProgramDescription);
        }

        // in case the input is wrong, and represents no existing choice
        else
        {
            printf("No such option!\n");
        }

        // after this iteration of the loop, asking for a new input so the program will continue to run
        printf("enter number (for watching the options again, enter 4): ");
        scanf_s("%d", &Choice, sizeof(int));
    }

    printf("\nadiosss");
}