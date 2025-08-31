#include <stdio.h>
#include <stdlib.h>

int main(int argc, char* argv[])
{
    if (argc != 4)
    {
        printf("Invalid number of arguments.\n");
        printf("Usage: %s <infected_file_path> <start_byte> <end_byte>\n", argv[0]);
        return 1;
    }

    const char* infectedFilePath = argv[1];
    int startByte = atoi(argv[2]);
    int endByte = atoi(argv[3]);

    FILE* infectedFile = fopen(infectedFilePath, "rb");
    if (infectedFile == NULL)
    {
        printf("Error: Unable to open infected file: %s\n", infectedFilePath);
        return 1;
    }

    fseek(infectedFile, 0, SEEK_END);
    long fileSize = ftell(infectedFile);

    if (startByte < 0 || endByte >= fileSize || startByte > endByte)
    {
        printf("Error: Invalid byte range.\n");
        fclose(infectedFile);
        return 1;
    }

    long signatureSize = endByte - startByte + 1;

    fseek(infectedFile, startByte, SEEK_SET);

    char* signature = (char*)malloc(signatureSize);
    if (signature == NULL)
    {
        printf("Error: Unable to allocate memory for signature.\n");
        fclose(infectedFile);
        return 1;
    }

    if (fread(signature, 1, signatureSize, infectedFile) != signatureSize)
    {
        printf("Error: Unable to read virus signature from file.\n");
        free(signature);
        fclose(infectedFile);
        return 1;
    }

    fclose(infectedFile);

    FILE* signatureFile = fopen("VirusSignature.bin", "wb");
    if (signatureFile == NULL)
    {
        printf("Error: Unable to create signature file.\n");
        free(signature);
        return 1;
    }

    if (fwrite(signature, 1, signatureSize, signatureFile) != signatureSize)
    {
        printf("Error: Unable to write virus signature to file.\n");
        fclose(signatureFile);
        free(signature);
        return 1;
    }

    fclose(signatureFile);
    free(signature);

    printf("Virus signature extracted successfully!\n");

    return 0;
}