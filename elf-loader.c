#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>

void *map_elf(const char *filename)
{
    struct stat st;
    void *file;
    int fd;

    fd = open(filename, O_RDONLY);
    if (fd < 0)
	{
        perror("open");
        exit(1);
    }

    fstat(fd, &st);

    file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (file == MAP_FAILED)
	{
        perror("mmap");
        close(fd);
        exit(1);
    }

    return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
    void *elf_contents = map_elf(filename);
    unsigned char *elf_contents1 = (unsigned char *)elf_contents;

    // Validate magic bytes
    if (elf_contents1[0] != '\177' || elf_contents1[1] != 'E' || elf_contents1[2] != 'L' || elf_contents1[3] != 'F')
	{
        fprintf(stderr, "Not a valid ELF file\n");
        exit(3);
    }

    // Validate class is 64-bit
    if (((unsigned char *)elf_contents)[EI_CLASS] != ELFCLASS64)
	{
        fprintf(stderr, "Not a 64-bit ELF\n");
        exit(4);
    }

    Elf64_Ehdr *elfheader = (Elf64_Ehdr *)elf_contents;
    
    // Validate executable (if it is either exec or PIE)
    if (elfheader->e_type != ET_EXEC && elfheader->e_type != ET_DYN)
	{
        fprintf(stderr, "Not a static executable or static PIE\n");
        exit(5);
    }

    
    long long load_base = 0;
    if (elfheader->e_type == ET_DYN)
	{
        load_base = 0x557700000000;
    }

    Elf64_Phdr *prheader = (Elf64_Phdr *)(elf_contents + elfheader->e_phoff);

    // Load the PT_LOAD segments
    for (int i = 0; i < elfheader->e_phnum; i++)
	{
        Elf64_Phdr *temp = prheader + i;

        if (temp->p_type == PT_LOAD)
		{
            int extrasegmentsize = temp->p_filesz;
            int segmentsize = temp->p_memsz;
            
            //Offsetting the virtual address with the load base address 
            void *virtloadaddress = (void *)(temp->p_vaddr + load_base);
            void *segment = elf_contents + (int)temp->p_offset;

            const int tbpgsize = 4096;
            long long pageaddress = (long long)virtloadaddress & ~(4095);
            long long addressinpage = (long long)virtloadaddress - pageaddress;
            long long complete = addressinpage + segmentsize;

            // Try to map it at the calculated pageaddress
            void *mapping = mmap((void *)pageaddress, complete, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            
            if (mapping == MAP_FAILED)
			{
                perror("mmap segment");
                exit(1);
            }

            memcpy((void *)(pageaddress + addressinpage), segment, extrasegmentsize);

            int realprot = 0;

            if (temp->p_flags & PF_R)
			 realprot |= PROT_READ;

            if (temp->p_flags & PF_W)
			 realprot |= PROT_WRITE;

            if (temp->p_flags & PF_X)
			 realprot |= PROT_EXEC;

            mprotect((void *)pageaddress, complete, realprot);
        }
    }

    // Stack
    void *sp = NULL;
    int stacksize = 80000000;

    sp = mmap(NULL, stacksize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    long long esp = (long long)sp + stacksize;
    long long *stack = (long long *)esp;

    int nrenv = 0;
    while (envp[nrenv] != NULL)
        nrenv++;
    
    long long auxvcontents[32];
    int nraux = 0;
    unsigned char value[16] = {0};

    auxvcontents[nraux++] = AT_PHDR;
    auxvcontents[nraux++] = load_base + elfheader->e_phoff; 
    auxvcontents[nraux++] = AT_PHENT;
    auxvcontents[nraux++] = elfheader->e_phentsize;
    auxvcontents[nraux++] = AT_PHNUM;
    auxvcontents[nraux++] = elfheader->e_phnum;
    auxvcontents[nraux++] = AT_PAGESZ;
    auxvcontents[nraux++] = 4096;
    auxvcontents[nraux++] = AT_RANDOM;
    auxvcontents[nraux++] = (long long)value;
    auxvcontents[nraux++] = AT_NULL;
    auxvcontents[nraux++] = 0;

    char *new_envp[nrenv + 1];
    char *new_argv[argc + 1];

    for (int i = nrenv - 1; i >= 0; i--)
	{
        int len = strlen(*(envp + i)) + 1;
        stack = (long long *)((char *)stack - len);
        memcpy(stack, *(envp + i), len);
        *(new_envp + i) = (char *)stack;
    }
    new_envp[nrenv] = 0;

    for (int i = argc - 1; i >= 0; i--)
	{
        int len = strlen(*(argv + i)) + 1;
        stack = (long long *)((char *)stack - len);
        memcpy(stack, *(argv + i), len);
        *(new_argv + i) = (char *)stack;
    }
    new_argv[argc] = 0;

    // Align
    stack = (long long *)((long long)stack & ~0x7);

    for (int i = nraux - 1; i >= 0; i--)
	{
        stack--;
        *stack = *(auxvcontents + i);
    }

    stack--;
    *stack = 0;

    for (int i = nrenv - 1; i >= 0; i--)
	{
        stack--;
        *stack = (long long)*(new_envp + i);
    }

    stack--;
    *stack = 0;

    for (int i = argc - 1; i >= 0; i--)
	{
        stack--;
        *stack = (long long)*(new_argv + i);
    }

    stack--;
    *stack = argc;

    sp = (void *)stack;

    // Entry point
    void (*entry)() = (void (*)())(elfheader->e_entry + load_base);

    // Transfer control
    __asm__ __volatile__(
            "mov %0, %%rsp\n"
            "xor %%rbp, %%rbp\n"
            "jmp *%1\n"
            :
            : "r"(sp), "r"(entry)
            : "memory"
            );
}

int main(int argc, char **argv, char **envp)
{
    if (argc < 2)
	{
        fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
        exit(1);
    }

    load_and_run(argv[1], argc - 1, &argv[1], envp);
    return 0;
}