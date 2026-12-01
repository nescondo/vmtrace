#include <iostream>
#include <string>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <deque>
#include <algorithm>

// ensure -p options are spelled exactly
enum class Policy { NONE, FIFO, LRU, CLOCK, LFU };
bool parse_policy(const std::string &name, Policy &out) {
  if (name == "fifo") {
    out = Policy::FIFO;
    return true;
  }
  
  if (name == "lru") {
    out = Policy::LRU;
    return true;
  }
  
  if (name == "clock") {
    out = Policy::CLOCK;
    return true;
  }
  
  if (name == "LFU") {
    out = Policy::LFU;
    return true;
  }
  
  return false;
}

// FIFO page replacement: return true if page_num causes a page fault
bool fifo_page_fault(unsigned long long page_num, int max_pages, std::deque<unsigned long long> &frames) {
  // page in memory, no page fault
  if (std::find(frames.begin(), frames.end(), page_num) != frames.end()) {
    return false;
  }
  
  // page fault - evict oldest when when all allocated pages in use
  if ((int) frames.size() >= max_pages) {
    frames.pop_front();
  }
  frames.push_back(page_num);
  return true;
}
int main(int argc, char* argv[]) {
    // options
    int max_pages = 10;
    bool verbose = false;
    bool quiet = false;
    int opt;
    Policy policy = Policy::NONE;
    // leading '+' stops option parsing for vmtrace
    while ((opt = getopt(argc, argv, "+p:n:vq")) != -1) {
        switch (opt) {
            case 'p':
                if (!parse_policy(optarg, policy)) {
                  std::cerr << "Unknown policy: " << optarg << std::endl;
                  return 1;
                }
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
                std::cerr << "Usage: " << argv[0] << " -p: fifo,lfu,clock,lru; -n: max page alloc.; -v: verbose; -q: quiet mode command" << std::endl;
                return 1;
        }
    }
    if (policy == Policy::NONE) {
      std::cerr << "Missing -p policy (fifo, lru, clock, lfu)" << std::endl;
      return 1;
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
        unsigned long long mref = 0; // num. memory references so far
        unsigned long long cur_page = 0;
        unsigned long long pgfault = 0; // num. page faults so far
        std::deque<unsigned long long> fifo_frames; // pages in memory (fifo)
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
            if (policy == Policy::FIFO && fifo_page_fault(page_num, max_pages, fifo_frames)) {
              pgfault++;
            }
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
        std::printf("Page Allocation: %d, RefCount: %llu, Page Faults %llu (%.4f%%)\n", max_pages, mref, pgfault, mref ? 100.0 * pgfault / mref : 0.0);
        std::cout << "From Parent" << std::endl;
    }
    return 0;
}
