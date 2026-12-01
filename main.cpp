#include <iostream>
#include <string>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>

int main(int argc, char* argv[]) {
    // options
    std::string policy = "fifo";
    int max_pages = 10;
    bool verbose = false;
    bool quiet = false;
    int opt;
    // leading '+' stops option parsing for vmtrace
    while ((opt = getopt(argc, argv, "+p:n:vq")) != -1) {
        switch (opt) {
            case 'p':
                policy = optarg;
                break;
            case 'n':
                max_pages = std::stoi(optarg);
                break;
            case 'v':
                verbose = true;
                break;
            case 'q':
                quiet = true;
                break;
            default:
                std::cerr << "Usage: " << argv[0] << " -p: fifo,lifo,clock,lru; -n: max page alloc.; -v: verbose; -q: quiet mode command" << std::endl;
                return 1;
        }
    }
    if (optind >= argc) {
        std::cerr << "Missing command to trace" << std::endl;
        return 1;
    }
    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        char **args = &argv[optind];
        execvp(args[0], args);
    } else {
        user_regs_struct regs;
        unsigned long long mref = 0; // !!! number of memory references so far
        unsigned long long cur_page = 0;
        // Wait for the child to stop before starting to trace its system calls
        wait(nullptr);
        perror("After first wait in parent");
        ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr, PTRACE_O_TRACESYSGOOD);
        perror("After PTRACE_SETOPTIONS");
        // Start tracing at the (first) system call of the child process
        ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        perror("After PTRACE_SYSCALL");
        while(true) {
            pid_t who = wait(nullptr);
            if (errno)
                perror("After parent wait in loop");
            if (who == -1 || errno) break;
            // Get information about the current system call
            // get the CPU registers of the child (rip = addr. of next instruction)
            ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs);
            if (errno)
                perror("After GET_SYSCALL_INFO");
            if (errno) break;
            // get virtual page # from instruction addr
            unsigned long long mem_addr = regs.rip;
            unsigned long long page_num = mem_addr >> PAGE_SHIFT;
            mref++;
            if (!quiet) {
                if (page_num != cur_page) {
                    std::printf("[%llu] At: %llx Page: %llx\n", mref, mem_addr, page_num);
                    cur_page = page_num;
                }
                else if (verbose)
                    std::printf("[%llu] At: %llx\n", mref, mem_addr);
            }
            // Continue tracing to the next system call of the child process
            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        std::cout << "From Parent" << std::endl;
    }
    return 0;
}
