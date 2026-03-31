pragma solidity ^0.8.20;

contract SimpleTest {
    mapping(address => uint) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }


    function withdraw() public {
        uint bal = balances[msg.sender];
        require(bal > 0);

        (bool sent, ) = msg.sender.call{value: bal}("");
        require(sent, "Gonderilmedi");

        balances[msg.sender] = 0;
    }
}