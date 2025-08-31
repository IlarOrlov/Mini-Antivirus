#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dirent.h"

#define MAX_PATH_LENGTH 800
#define SIGNATURE_LENGTH 10000
#define QUICK_SCAN_PERCENTAGE 0.2

typedef struct
{
    char name[MAX_PATH_LENGTH];
    int infected;
} FileInfo;

void scanFolder(const char* folderPath, const char* signaturePath, int quickScan);
int isInfected(const char* filePath, const char* signaturePath, int quickScan);
int compareFileNames(const void* a, const void* b);

int main(int argc, char* argv[])
{
    if (argc != 3)
    {
        printf("Invalid number of arguments.\n");
        printf("Usage: %s <folder_path> <virus_signature_path>\n", argv[0]);
        return 1;
    }

    printf("Anti-virus began! Welcome!\n\n");
    printf("Folder to scan: %s\n", argv[1]);
    printf("Virus signature: %s\n\n", argv[2]);

    printf("Press 0 for a normal scan or any other key for a quick scan: ");
    int quickScan;
    scanf("%d", &quickScan);

    printf("\n");

    scanFolder(argv[1], argv[2], quickScan == 0 ? 0 : 1);

    printf("\nAnti-virus completed! Goodbye!\n");

    getchar();
    getchar();
    return 0;
}

/*
* Gets the path of folder with files, path of file with infected signature and logical value (0 - 1) if quickScan enabled
* scanning the folder and printing their result of scan
*/
void scanFolder(const char* folderPath, const char* signaturePath, int quickScan)
{
    DIR* dir = opendir(folderPath);
    if (dir == NULL)
    {
        printf("Error: Unable to open folder: %s\n", folderPath);
        return;
    }

    char logPath[MAX_PATH_LENGTH];
    strcpy(logPath, folderPath);
    strcat(logPath, "/AntiVirusLog.txt");

    FILE* logFile = fopen(logPath, "w");
    if (logFile == NULL)
    {
        printf("Error: Unable to create log file: %s\n", logPath);
        closedir(dir);
        return;
    }

    fprintf(logFile, "Anti-virus began! Welcome!\n\n");
    fprintf(logFile, "Folder to scan:\n%s\n", folderPath);
    fprintf(logFile, "Virus signature:\n%s\n\n", signaturePath);

    fprintf(logFile, "Scanning option:\n%s Scan\n\n", quickScan ? "Quick" : "Normal");

    fprintf(logFile, "Results:\n");

    FileInfo* files = NULL;
    int numFiles = 0;

    struct dirent* entry;
    while ((entry = readdir(dir)) != NULL)
    {
        if (entry->d_type != DT_DIR) // if it is a folder don't process it
        {
            char filePath[MAX_PATH_LENGTH];
            strcpy(filePath, folderPath);
            strcat(filePath, "/");
            strcat(filePath, entry->d_name);

            int infected = isInfected(filePath, signaturePath, quickScan);

            FileInfo fileInfo;
            strcpy(fileInfo.name, filePath);
            fileInfo.infected = infected;

            files = (FileInfo*)realloc(files, (numFiles + 1) * sizeof(FileInfo));
            files[numFiles++] = fileInfo;
        }
    }

    qsort(files, numFiles, sizeof(FileInfo), compareFileNames);

    for (int i = 0; i < numFiles; i++)
    {
        FileInfo fileInfo = files[i];

        fprintf(logFile, "%s - %s", fileInfo.name, (fileInfo.infected ? "Infected!" : "Clean"));
        if (quickScan && fileInfo.infected)
        {
            if (fileInfo.infected == 2)
            {
                fprintf(logFile, " (first %d%%)", (int)(QUICK_SCAN_PERCENTAGE * 100));
            }
            else if (fileInfo.infected == 3)
            {
                fprintf(logFile, " (last %d%%)", (int)(QUICK_SCAN_PERCENTAGE * 100));
            }
        }
        fprintf(logFile, "\n");

        printf("%s - %s", fileInfo.name, (fileInfo.infected ? "Infected!" : "Clean"));
        if (quickScan && fileInfo.infected)
        {
            if (fileInfo.infected == 2)
            {
                printf(" (first %d%%)", (int)(QUICK_SCAN_PERCENTAGE * 100));
            }
            else if (fileInfo.infected == 3)
            {
                printf(" (last %d%%)", (int)(QUICK_SCAN_PERCENTAGE * 100));
            }
        }
        printf("\n");
    }

    fprintf(logFile, "\nScan Completed.\n");
    fclose(logFile);
    closedir(dir);

    free(files);

    printf("See log path for results: %s\n", logPath);
}

/*
* Gets: path of the current file, and path of the file with virus and logical value (0 - 1) if quickScan enabled
* Opens the files and analyzes their memory value
* returns the infection level of the file:
* 0 - not infected
* 1 - infected somewhere
* 2 - infected at the start 20%
* 3 - infected at the end 20%
*/
int isInfected(const char* filePath, const char* signaturePath, int quickScan)
{
    FILE* file = fopen(filePath, "rb");
    if (file == NULL)
    {
        printf("%s - Error: Unable to open file.\n", filePath);
        return 0;  // Treat as clean if unable to open file
    }

    FILE* signatureFile = fopen(signaturePath, "rb");
    if (signatureFile == NULL)
    {
        printf("Error: Unable to open virus signature file: %s\n", signaturePath);
        fclose(file);
        return 0;  // Treat as clean if unable to open signature file
    }

    fseek(signatureFile, 0, SEEK_END);
    long signatureSize = ftell(signatureFile);
    fseek(signatureFile, 0, SEEK_SET);

    char* signature = (char*)malloc(signatureSize);
    if (signature == NULL)
    {
        printf("Error: Unable to allocate memory for signature.\n");
        fclose(file);
        fclose(signatureFile);
        return 0;  // Treat as clean if unable to allocate memory
    }

    if (fread(signature, 1, signatureSize, signatureFile) != signatureSize)
    {
        printf("Error: Unable to read virus signature from file: %s\n", signaturePath);
        free(signature);
        fclose(file);
        fclose(signatureFile);
        return 0;  // Treat as clean if unable to read signature
    }

    int infected = 0;

    fseek(file, 0, SEEK_END);
    long fileSize = ftell(file);
    fseek(file, 0, SEEK_SET);

    char* fileContent = (char*)malloc(fileSize);
    if (fileContent == NULL)
    {
        printf("Error: Unable to allocate memory for file content.\n");
        free(signature);
        fclose(file);
        fclose(signatureFile);
        return 0;  // Treat as clean if unable to allocate memory
    }

    if (fread(fileContent, 1, fileSize, file) != fileSize)
    {
        printf("Error: Unable to read file content: %s\n", filePath);
        free(signature);
        free(fileContent);
        fclose(file);
        fclose(signatureFile);
        return 0;  // Treat as clean if unable to read file content
    }

    if (quickScan)
    {
        long scanSize = fileSize * QUICK_SCAN_PERCENTAGE;
        long i = 0;

        for (i = 0; i < fileSize - signatureSize + 1; i++)
        {
            if (memcmp(&fileContent[i], signature, signatureSize) == 0)
            {
                infected = 1;
                break;  // File is infected
            }
        }

        for (i = 0; i < scanSize - signatureSize + 1; i++)
        {
            if (memcmp(&fileContent[i], signature, signatureSize) == 0)
            {
                infected = 2;
                break;  // File is infected in the first 20%
            }
        }

        for (i = fileSize - scanSize; i < fileSize - signatureSize + 1; i++)
        {
            if (memcmp(&fileContent[i], signature, signatureSize) == 0) {
                infected = 3;
                break;  // File is infected in the last 20%
            }
        }
    }
    else
    {
        long i;
        for (i = 0; i < fileSize - signatureSize + 1; i++)
        {
            if (memcmp(&fileContent[i], signature, signatureSize) == 0)
            {
                infected = 1;
                break;  // File is infected
            }
        }
    }

    free(signature);
    free(fileContent);
    fclose(file);
    fclose(signatureFile);

    return infected;
}

/*
* Gets: object of struct (file) a and b
* checks their names, who is first in alphabethical comparison
* Returns: value of str compare, 0, >0, <0
*/
int compareFileNames(const void* a, const void* b)
{
    FileInfo* fileA = (FileInfo*)a;
    FileInfo* fileB = (FileInfo*)b;

    return strcmp(fileA->name, fileB->name);
}